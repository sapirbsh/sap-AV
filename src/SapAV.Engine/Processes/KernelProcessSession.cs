using System.Collections.Concurrent;
using System.Globalization;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;
using SapAV.Core.Processes;

namespace SapAV.Engine.Processes;

/// <summary>A live ETW real-time session delivering Kernel-Process start/stop records. Faked in tests.</summary>
public interface IKernelProcessSession : IDisposable
{
    string Name { get; }

    /// <summary>Events the OS reports lost for this session so far; null when it can't be read.</summary>
    long? EventsLost { get; }

    /// <summary>
    /// Delivers records on the calling thread until the session is stopped. Each event goes through
    /// <see cref="KernelProcessDispatch.Deliver"/>: a failure while decoding or handling one event goes to <paramref name="onError"/>
    /// and the stream continues.
    /// </summary>
    void Run(Action<KernelProcessRecord> onRecord, Action<Exception> onError);

    /// <summary>Stops the OS session (Run then returns). Idempotent, callable from any thread, never throws.</summary>
    void Stop();
}

/// <summary>Creates <see cref="IKernelProcessSession"/>s and manages sap-AV's ETW session names. Faked in tests.</summary>
public interface IKernelProcessSessionFactory
{
    /// <summary>True / false when the process can (not) control ETW sessions; null when unknown.</summary>
    bool? IsElevated();

    /// <summary>Names of the ETW sessions running on this machine (empty when they can't be listed).</summary>
    IReadOnlyList<string> GetActiveSessionNames();

    /// <summary>Stops the session with this name if it exists (a leftover from a crashed run). Never throws.</summary>
    bool StopSession(string name);

    /// <summary>Creates the session and enables the provider. Throws on failure (access denied, no resources, …); nothing leaks.</summary>
    IKernelProcessSession Create(string name, int bufferSizeMB);
}

/// <summary>The real factory: TraceEvent's <see cref="TraceEventSession"/> on Microsoft-Windows-Kernel-Process.</summary>
public sealed class TraceEventKernelProcessSessionFactory : IKernelProcessSessionFactory
{
    public static TraceEventKernelProcessSessionFactory Instance { get; } = new();

    public bool? IsElevated() => TraceEventSession.IsElevated();

    public IReadOnlyList<string> GetActiveSessionNames()
    {
        try
        {
            return [.. TraceEventSession.GetActiveSessionNames()];
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return [];
        }
    }

    public bool StopSession(string name)
    {
        try
        {
            using var existing = TraceEventSession.GetActiveSession(name);
            if (existing is null)
            {
                return false;
            }

            existing.StopOnDispose = true;
            return existing.Stop(noThrow: true);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return false;
        }
    }

    public IKernelProcessSession Create(string name, int bufferSizeMB) => new TraceEventKernelProcessSession(name, bufferSizeMB, Capture);

    /// <summary>
    /// Test hook (CI diagnostics for the real-ETW test): when set, sessions from this factory keep their latest raw records here.
    /// Never set by the engine (<see cref="Instance"/> has none).
    /// </summary>
    internal KernelProcessRawCapture? Capture { get; init; }
}

/// <summary>
/// A real-time ETW session with only Microsoft-Windows-Kernel-Process (keyword WINEVENT_KEYWORD_PROCESS: process start and stop)
/// enabled. <see cref="TraceEventSessionOptions.Create"/> replaces a same-name session left by a crashed run, StopOnDispose is
/// on (the finalizer stops it too), and every live session is registered with <see cref="EtwSessionRegistry"/>, which stops
/// it on process exit or an unhandled exception. Only event metadata is read.
/// </summary>
internal sealed class TraceEventKernelProcessSession : IKernelProcessSession
{
    /// <summary>Microsoft-Windows-Kernel-Process.</summary>
    public static readonly Guid ProviderGuid = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");

    /// <summary>WINEVENT_KEYWORD_PROCESS: ProcessStart (1) and ProcessStop (2).</summary>
    public const ulong ProcessKeyword = 0x10;

    public const int ProcessStartId = 1;
    public const int ProcessStopId = 2;

    private readonly TraceEventSession _session;
    private readonly KernelProcessRawCapture? _capture;
    private int _stopped;

    public TraceEventKernelProcessSession(string name, int bufferSizeMB, KernelProcessRawCapture? capture = null)
    {
        Name = name;
        _capture = capture;
        _session = new TraceEventSession(name, TraceEventSessionOptions.Create)
        {
            StopOnDispose = true,
            BufferSizeMB = Math.Clamp(bufferSizeMB, 1, 64),
        };
        EtwSessionRegistry.Register(this);
        try
        {
            _session.EnableProvider(ProviderGuid, TraceEventLevel.Informational, ProcessKeyword);
        }
        catch
        {
            Stop();
            throw;
        }
    }

    public string Name { get; }

    public long? EventsLost
    {
        get
        {
            try
            {
                return Volatile.Read(ref _stopped) == 0 ? _session.EventsLost : null;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                return null;
            }
        }
    }

    public void Run(Action<KernelProcessRecord> onRecord, Action<Exception> onError)
    {
        ArgumentNullException.ThrowIfNull(onRecord);
        ArgumentNullException.ThrowIfNull(onError);
        var source = _session.Source;
        var capture = _capture;
        source.Dynamic.All += data => KernelProcessDispatch.Deliver(() =>
        {
            if (data.ProviderGuid != ProviderGuid)
            {
                return null;
            }

            int id = (int)data.ID;
            return id is ProcessStartId or ProcessStopId
                ? Extract(data, id == ProcessStartId ? ProcessEventKind.Started : ProcessEventKind.Stopped, capture)
                : null;
        }, onRecord, onError);
        source.Process();
    }

    public void Stop()
    {
        if (Interlocked.Exchange(ref _stopped, 1) != 0)
        {
            return;
        }

        EtwSessionRegistry.Unregister(this);
        try
        {
            _session.Stop(noThrow: true);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Dispose below tries again.
        }

        try
        {
            _session.Dispose();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // best effort: the next start replaces a same-name session anyway
        }
    }

    public void Dispose() => Stop();

    /// <summary>
    /// The header's process ID is the logging process's (kept for the forgery checks); the subject process is in the payload. A
    /// missing payload ProcessID stays null (L1): the mapper rejects it instead of trusting the header. TraceEvent gives the
    /// v3+ start event's MandatoryLabel (win:SID) an unknown size and so can't decode the ImageName after it: a start without a
    /// decoded image name is completed from the raw payload (<see cref="KernelProcessStartPayload.CompleteStart"/>).
    /// </summary>
    private static KernelProcessRecord Extract(TraceEvent data, ProcessEventKind kind, KernelProcessRawCapture? capture)
    {
        var timestamp = KernelProcessPayload.ToUtc(data.TimeStamp) ?? DateTimeOffset.UtcNow;
        int header = data.ProcessID;
        int? pid = KernelProcessPayload.ToInt32(data.PayloadByName("ProcessID"));
        var create = KernelProcessPayload.ToUtc(data.PayloadByName("CreateTime"));
        object? decodedImage = data.PayloadByName("ImageName");
        byte[]? payload = null;
        KernelProcessRecord record;
        if (kind == ProcessEventKind.Started)
        {
            record = new KernelProcessRecord(kind, header, pid, KernelProcessPayload.ToInt32(data.PayloadByName("ParentProcessID")), create,
                KernelProcessPayload.ToInt32(data.PayloadByName("SessionID")), decodedImage as string, timestamp);
            record = KernelProcessStartPayload.CompleteStart(record, data.Version, () => payload ??= data.EventData());
        }
        else
        {
            var exit = KernelProcessPayload.ToUtc(data.PayloadByName("ExitTime"));
            record = new KernelProcessRecord(kind, header, pid, null, create, null, decodedImage as string, exit ?? timestamp,
                KernelProcessPayload.ToInt32(data.PayloadByName("ExitCode")));
        }

        capture?.Record(record, data.Version, payload ?? data.EventData(), data.PayloadNames, decodedImage); // tests only
        return record;
    }
}

/// <summary>Runs one event's decode + handling so that nothing escapes into TraceEvent's dispatch loop (E8 review M1).</summary>
public static class KernelProcessDispatch
{
    /// <summary>
    /// Calls <paramref name="extract"/> and, for a non-null record, <paramref name="onRecord"/>. Any exception except
    /// <see cref="OutOfMemoryException"/> goes to <paramref name="onError"/> (which must not throw), so one bad event never ends
    /// the session.
    /// </summary>
    public static void Deliver(Func<KernelProcessRecord?> extract, Action<KernelProcessRecord> onRecord, Action<Exception> onError)
    {
        try
        {
            if (extract() is { } record)
            {
                onRecord(record);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            try
            {
                onError(ex);
            }
            catch (Exception inner) when (inner is not OutOfMemoryException)
            {
                // nothing may escape into the dispatch loop
            }
        }
    }
}

/// <summary>
/// Every ETW session this process owns, stopped on <see cref="AppDomain.ProcessExit"/> and on an unhandled exception, so a
/// crash that still runs managed shutdown code never leaks a kernel trace session. (A hard kill can't run anything: the next
/// start replaces the fixed-name session, and test sessions carry the owner's PID so orphans can be found.)
/// </summary>
internal static class EtwSessionRegistry
{
    private static readonly ConcurrentDictionary<IKernelProcessSession, byte> Sessions = new();
    private static int _hooked;

    public static int Count => Sessions.Count;

    public static void Register(IKernelProcessSession session)
    {
        if (Interlocked.Exchange(ref _hooked, 1) == 0)
        {
            AppDomain.CurrentDomain.ProcessExit += (_, _) => StopAll();
            AppDomain.CurrentDomain.UnhandledException += (_, _) => StopAll();
        }

        Sessions.TryAdd(session, 0);
    }

    public static void Unregister(IKernelProcessSession session) => Sessions.TryRemove(session, out _);

    public static void StopAll()
    {
        foreach (var session in Sessions.Keys)
        {
            try
            {
                session.Stop();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // keep stopping the others
            }
        }
    }
}

/// <summary>sap-AV ETW session names that carry an owner PID (<c>…-p1234-…</c>), for orphan cleanup after a hard kill.</summary>
public static class EtwSessionNames
{
    /// <summary>A unique name <c>{prefix}p{pid}-{suffix}</c> for a short-lived (test) session.</summary>
    public static string WithOwner(string prefix, int ownerPid, string suffix) =>
        string.Create(CultureInfo.InvariantCulture, $"{prefix}p{ownerPid}-{suffix}");

    /// <summary>The sessions under <paramref name="prefix"/> whose owner PID no longer runs.</summary>
    public static IReadOnlyList<string> FindOrphaned(IEnumerable<string> activeNames, string prefix, Func<int, bool> isAlive)
    {
        ArgumentNullException.ThrowIfNull(activeNames);
        ArgumentException.ThrowIfNullOrEmpty(prefix);
        ArgumentNullException.ThrowIfNull(isAlive);
        if (!prefix.StartsWith(ProcessEventSourceOptions.SessionNamePrefix, StringComparison.Ordinal))
        {
            throw new ArgumentException("only sap-AV session names can be cleaned up", nameof(prefix));
        }

        var orphaned = new List<string>();
        foreach (var name in activeNames)
        {
            if (name is null || !name.StartsWith(prefix + "p", StringComparison.Ordinal))
            {
                continue;
            }

            var rest = name.AsSpan(prefix.Length + 1);
            int dash = rest.IndexOf('-');
            if (dash > 0 && int.TryParse(rest[..dash], NumberStyles.None, CultureInfo.InvariantCulture, out int pid) && !isAlive(pid))
            {
                orphaned.Add(name);
            }
        }

        return orphaned;
    }
}
