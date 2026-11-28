using System.Buffers.Binary;
using System.Collections.Concurrent;
using SapAV.Core.Processes;

namespace SapAV.Engine.Processes;

/// <summary>
/// Test hook for the real-ETW integration test: keeps the latest raw Kernel-Process record per PID and event kind (event
/// version, the first <see cref="HeadBytes"/> payload bytes, TraceEvent's field names and decoded ImageName, and the record that
/// was built), so a failure that only shows on CI explains itself. Set only by tests through
/// <see cref="TraceEventKernelProcessSessionFactory.Capture"/>; the engine never captures. Bounded and thread-safe.
/// </summary>
internal sealed class KernelProcessRawCapture
{
    /// <summary>Most records kept (one per PID and kind); later PIDs are ignored once full.</summary>
    public const int MaxEvents = 1024;

    /// <summary>Payload bytes kept per record.</summary>
    public const int HeadBytes = 128;

    private const int MaxDecodedChars = 300;

    private readonly ConcurrentDictionary<(int ProcessId, ProcessEventKind Kind), KernelProcessRawEvent> _events = new();

    public void Record(KernelProcessRecord record, int version, ReadOnlySpan<byte> payload, IEnumerable<string>? fieldNames,
        object? decodedImageName)
    {
        ArgumentNullException.ThrowIfNull(record);
        int pid = record.ProcessId ?? (payload.Length >= 4 ? BinaryPrimitives.ReadInt32LittleEndian(payload) : -1);
        var key = (pid, record.Kind);
        if (_events.Count >= MaxEvents && !_events.ContainsKey(key))
        {
            return;
        }

        _events[key] = new KernelProcessRawEvent(version, payload.Length, payload[..Math.Min(payload.Length, HeadBytes)].ToArray(),
            string.Join(", ", fieldNames ?? []), Describe(decodedImageName), record);
    }

    public KernelProcessRawEvent? Find(int processId, ProcessEventKind kind) =>
        _events.TryGetValue((processId, kind), out var captured) ? captured : null;

    private static string Describe(object? value) => value switch
    {
        null => "null",
        string s => $"\"{(s.Length > MaxDecodedChars ? s[..MaxDecodedChars] + "..." : s)}\" (string)",
        _ => $"{value} ({value.GetType().Name})",
    };
}

/// <summary>One record kept by <see cref="KernelProcessRawCapture"/>.</summary>
/// <param name="Version">The event header's version.</param>
/// <param name="PayloadLength">The whole payload's length in bytes.</param>
/// <param name="PayloadHead">At most the first <see cref="KernelProcessRawCapture.HeadBytes"/> payload bytes.</param>
/// <param name="FieldNames">The field names TraceEvent knows for the event (from the manifest).</param>
/// <param name="DecodedImageName">What TraceEvent returned for ImageName, with its type.</param>
/// <param name="Record">The record that was built from the event (after the raw fallback).</param>
internal sealed record KernelProcessRawEvent(
    int Version,
    int PayloadLength,
    byte[] PayloadHead,
    string FieldNames,
    string DecodedImageName,
    KernelProcessRecord Record);
