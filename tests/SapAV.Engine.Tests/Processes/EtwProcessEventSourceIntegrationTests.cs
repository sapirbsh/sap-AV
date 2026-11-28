using System.Diagnostics;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using SapAV.Core.Processes;
using SapAV.Engine.Processes;
using SapAV.Engine.Tests.TestSupport;

namespace SapAV.Engine.Tests.Processes;

/// <summary>
/// E8: the one real ETW test. A uniquely named test session (owner PID in its name) sees a harmless child process
/// (<c>cmd.exe /c exit 0</c>) start and stop. Runs only elevated with a working ETW session; the session is always stopped.
/// It has only run on CI, so a failure message carries the raw event (version and payload bytes) to show the cause.
/// </summary>
public sealed class EtwProcessEventSourceIntegrationTests
{
    [RequiresFact(Requires.RunningElevated, Requires.EtwSession)]
    public async Task RealSession_SeesAChildProcessStartAndStop()
    {
        TestRequirements.StopOrphanedTestEtwSessions();
        var options = new ProcessEventSourceOptions
        {
            StartInConsole = true,
            SessionName = EtwSessionNames.WithOwner(TestRequirements.TestEtwSessionPrefix, Environment.ProcessId, Guid.NewGuid().ToString("N")[..8]),
        };
        var capture = new KernelProcessRawCapture();
        var factory = new TraceEventKernelProcessSessionFactory { Capture = capture };
        var source = new EtwProcessEventSource(options, NullLogger.Instance, TimeProvider.System, factory, ToolhelpProcessSnapshot.Instance,
            NativeProcessInfoReader.Instance, new DevicePathMapper().ToWin32);
        try
        {
            using var sub = source.Subscribe(capacity: ProcessEventSubscription.MaxCapacity);
            var status = await source.StartAsync();
            Assert.True(status.IsReceiving, $"{status.Health}: {status.Detail}");
            Assert.Contains(source.GetKnownProcesses(), p => p.ProcessId == Environment.ProcessId && p.IsPreExisting);

            using var child = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/c exit 0")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
            })!;
            int childPid = child.Id;
            await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));

            ProcessEvent? started = null, stopped = null;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            while ((started is null || stopped is null) && !timeout.IsCancellationRequested)
            {
                ProcessEvent e;
                try
                {
                    e = await sub.Reader.ReadAsync(timeout.Token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                if (e.ProcessId != childPid)
                {
                    continue;
                }

                if (e.Kind == ProcessEventKind.Started && e.ParentProcessId == Environment.ProcessId)
                {
                    started = e;
                }
                else if (e.Kind == ProcessEventKind.Stopped && started is not null && e.Key == started.Key)
                {
                    stopped = e;
                }
            }

            Assert.True(started?.ImagePath?.EndsWith("cmd.exe", StringComparison.OrdinalIgnoreCase) == true,
                $"No start event with a cmd.exe image path for the child (PID {childPid}); got {started?.ToString() ?? "none"}."
                + Environment.NewLine + Diagnostics(capture, source, childPid, ProcessEventKind.Started));
            Assert.NotNull(started);
            Assert.Equal(Environment.ProcessId, started.ParentProcessId);
            Assert.EndsWith("cmd.exe", started.ImagePath, StringComparison.OrdinalIgnoreCase);
            Assert.NotNull(started.StartTime);
            Assert.True(stopped is not null,
                $"No stop event for the child (PID {childPid})." + Environment.NewLine + Diagnostics(capture, source, childPid, ProcessEventKind.Stopped));
            Assert.Equal(0, stopped.ExitCode);
            Assert.Null(source.FindProcess(started.Key));
        }
        finally
        {
            source.Dispose();
        }

        Assert.DoesNotContain(options.SessionName, factory.GetActiveSessionNames());
    }

    [Fact]
    public void FailureMessage_ShowsTheEventVersion_AndAHexDumpOfThePayloadHead()
    {
        var capture = new KernelProcessRawCapture();
        byte[] payload = [.. Enumerable.Range(0, 200).Select(i => (byte)i)];
        var record = new KernelProcessRecord(ProcessEventKind.Started, 7, 42, 7, DateTimeOffset.UnixEpoch, 1, null, DateTimeOffset.UnixEpoch,
            RawPayloadStatus: KernelProcessRawStatus.Malformed);
        capture.Record(record, 4, payload, ["ProcessID", "MandatoryLabel", "ImageName"], null);
        using var source = new EtwProcessEventSource(new ProcessEventSourceOptions(), NullLogger.Instance, TimeProvider.System,
            new EtwProcessEventSourceTests.FakeSessionFactory(), new EtwProcessEventSourceTests.FixedSnapshot([]),
            new EtwProcessEventSourceTests.FixedInfo(), p => p);

        string text = Diagnostics(capture, source, 42, ProcessEventKind.Started);

        Assert.Contains("version 4, payload 200 bytes", text, StringComparison.Ordinal);
        Assert.Contains("TraceEvent ImageName: null", text, StringComparison.Ordinal);
        Assert.Contains("RawPayloadStatus = Malformed", text, StringComparison.Ordinal);
        Assert.Contains("0070  70 71 72 73 74 75 76 77 78 79 7a 7b 7c 7d 7e 7f  pqrstuvwxyz{|}~.", text, StringComparison.Ordinal);
        Assert.DoesNotContain("\n0080  ", text, StringComparison.Ordinal); // the first 128 bytes only
        Assert.Contains("No raw Stopped event was captured for PID 42", Diagnostics(capture, source, 42, ProcessEventKind.Stopped), StringComparison.Ordinal);
    }

    /// <summary>The source's counters and the captured raw event for <paramref name="pid"/>: version, fields, hex dump of the payload head.</summary>
    internal static string Diagnostics(KernelProcessRawCapture capture, EtwProcessEventSource source, int pid, ProcessEventKind kind)
    {
        var status = source.Status;
        var text = new StringBuilder()
            .AppendLine($"Source: {status.Health} ({status.Detail}); received {status.EventsReceived}, rejected {status.RejectedEvents}, "
                + $"lost {status.LostEvents}, errors {source.Errors}, raw-payload ID mismatches {source.RawPayloadMismatches}.");
        if (capture.Find(pid, kind) is not { } raw)
        {
            return text.Append($"No raw {kind} event was captured for PID {pid}.").ToString();
        }

        text.AppendLine($"Raw {kind} event for PID {pid}: version {raw.Version}, payload {raw.PayloadLength} bytes.")
            .AppendLine($"TraceEvent fields: {raw.FieldNames}")
            .AppendLine($"TraceEvent ImageName: {raw.DecodedImageName}")
            .AppendLine($"Record: {raw.Record}")
            .AppendLine($"First {raw.PayloadHead.Length} payload bytes:");
        for (int offset = 0; offset < raw.PayloadHead.Length; offset += 16)
        {
            var line = raw.PayloadHead.AsSpan(offset, Math.Min(16, raw.PayloadHead.Length - offset)).ToArray();
            string hex = string.Join(' ', line.Select(b => b.ToString("x2")));
            string ascii = new([.. line.Select(b => b is >= 0x20 and < 0x7F ? (char)b : '.')]);
            text.AppendLine($"{offset:x4}  {hex,-47}  {ascii}");
        }

        return text.ToString();
    }
}
