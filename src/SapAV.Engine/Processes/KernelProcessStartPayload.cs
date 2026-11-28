using System.Buffers.Binary;
using System.Text;
using SapAV.Core.Processes;

namespace SapAV.Engine.Processes;

/// <summary>The outcome of <see cref="KernelProcessStartPayload.Parse"/>.</summary>
public enum KernelProcessRawStatus
{
    /// <summary>The bytes fit the layout of the event's version and a non-empty image name was read.</summary>
    Parsed,

    /// <summary>The event version has no known layout (versions 0 to 4 are known): nothing was read.</summary>
    UnknownVersion,

    /// <summary>The bytes don't fit the layout: too short, an invalid SID, an empty name, or no NUL terminator within the cap.</summary>
    Malformed,

    /// <summary>
    /// ProcessID or ParentProcessID in the bytes differ from the values TraceEvent decoded, so the layout isn't the expected one
    /// and nothing is taken from it (counted by <see cref="EtwProcessEventSource.RawPayloadMismatches"/>).
    /// </summary>
    IdMismatch,
}

/// <summary>What <see cref="KernelProcessStartPayload.Parse"/> read. The image name is untrusted and not yet sanitized.</summary>
public readonly record struct KernelProcessStartFields(
    KernelProcessRawStatus Status,
    string? ImageName = null,
    ProcessIntegrityLevel IntegrityLevel = ProcessIntegrityLevel.Unknown);

/// <summary>
/// Reads the image name (and the mandatory label's integrity level) straight from the bytes of a Microsoft-Windows-Kernel-Process
/// ProcessStart (event 1) payload. TraceEvent 4.0.0 gives a win:SID field an unknown size, so it can't decode any field after
/// the MandatoryLabel of a version 3/4 event: ImageName comes back null (seen on CI, 2026-11-18).
/// </summary>
/// <remarks>
/// <para>
/// Layouts, from the provider manifest (ETW payloads are packed and little-endian):
/// <list type="bullet">
/// <item>v0: ProcessID u32, CreateTime FILETIME, ParentProcessID u32 (offset 12), SessionID u32, then ImageName at 20.</item>
/// <item>v1/v2: the same plus Flags u32, so ImageName is at 24 (v2 adds fields after the name).</item>
/// <item>v3/v4: ProcessID u32, ProcessSequenceNumber u64, CreateTime FILETIME, ParentProcessID u32 (offset 20),
/// ParentProcessSequenceNumber u64, SessionID u32, Flags u32, ProcessTokenElevationType u32, ProcessTokenIsElevated u32
/// (48 bytes), MandatoryLabel SID, then ImageName (v4 adds a field at the end).</item>
/// </list>
/// ImageName is a NUL-terminated UTF-16 string. The provider has inserted fields in the middle between versions (v3), so an
/// unknown version is never parsed with a guessed layout.
/// </para>
/// <para>
/// The bytes are untrusted: any user-mode process can log events under the provider GUID (E8 review H1). Every read is
/// bounds-checked, nothing here throws, and the payload's ProcessID and ParentProcessID must equal the values TraceEvent decoded
/// from the same event, so a layout mix-up never produces a wrong name.
/// </para>
/// </remarks>
public static class KernelProcessStartPayload
{
    /// <summary>Longest image name read (the extended-path limit). A longer name, or one without a terminator, is malformed.</summary>
    public const int MaxImageNameChars = 32767;

    /// <summary>SID_MAX_SUB_AUTHORITIES.</summary>
    public const int MaxSubAuthorities = 15;

    /// <summary>Revision, sub-authority count and the 6-byte identifier authority.</summary>
    private const int SidHeaderSize = 8;

    /// <summary>SECURITY_MANDATORY_LABEL_AUTHORITY (S-1-16), big-endian as stored in a SID.</summary>
    private static ReadOnlySpan<byte> MandatoryLabelAuthority => [0, 0, 0, 0, 0, 16];

    /// <summary>
    /// Reads a ProcessStart payload of event version <paramref name="version"/>. <paramref name="processId"/> and
    /// <paramref name="parentProcessId"/> are the values TraceEvent decoded; the bytes must carry the same ones.
    /// </summary>
    public static KernelProcessStartFields Parse(ReadOnlySpan<byte> payload, int version, int processId, int parentProcessId)
    {
        if (!TryGetLayout(version, out var layout))
        {
            return new(KernelProcessRawStatus.UnknownVersion);
        }

        if (payload.Length < layout.FixedSize)
        {
            return new(KernelProcessRawStatus.Malformed);
        }

        if (BinaryPrimitives.ReadInt32LittleEndian(payload) != processId
            || BinaryPrimitives.ReadInt32LittleEndian(payload[layout.ParentOffset..]) != parentProcessId)
        {
            return new(KernelProcessRawStatus.IdMismatch);
        }

        var rest = payload[layout.FixedSize..];
        var integrity = ProcessIntegrityLevel.Unknown;
        if (layout.HasMandatoryLabel)
        {
            if (!TryReadSid(rest, out int sidSize, out integrity))
            {
                return new(KernelProcessRawStatus.Malformed);
            }

            rest = rest[sidSize..];
        }

        return TryReadNulTerminatedUtf16(rest, out string? name)
            ? new(KernelProcessRawStatus.Parsed, name, integrity)
            : new(KernelProcessRawStatus.Malformed);
    }

    /// <summary>
    /// <paramref name="record"/> completed from the raw payload when it is a start whose image name TraceEvent couldn't decode:
    /// with the raw image name and integrity level when the bytes parse and carry the decoded IDs, otherwise only marked with the
    /// parse result. Anything else (a stop, a decoded name, a start without decoded IDs to check against) is returned unchanged
    /// and <paramref name="readPayload"/> isn't called.
    /// </summary>
    public static KernelProcessRecord CompleteStart(KernelProcessRecord record, int version, Func<byte[]> readPayload)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(readPayload);
        if (record.Kind != ProcessEventKind.Started || !string.IsNullOrEmpty(record.ImageName)
            || record.ProcessId is not { } pid || record.ParentProcessId is not { } parent)
        {
            return record;
        }

        var raw = Parse(readPayload(), version, pid, parent);
        return raw.Status == KernelProcessRawStatus.Parsed
            ? record with { ImageName = raw.ImageName, IntegrityLevel = raw.IntegrityLevel, RawPayloadStatus = raw.Status }
            : record with { RawPayloadStatus = raw.Status };
    }

    private static bool TryGetLayout(int version, out Layout layout)
    {
        layout = version switch
        {
            0 => new Layout(ParentOffset: 12, FixedSize: 20, HasMandatoryLabel: false),
            1 or 2 => new Layout(ParentOffset: 12, FixedSize: 24, HasMandatoryLabel: false),
            3 or 4 => new Layout(ParentOffset: 20, FixedSize: 48, HasMandatoryLabel: true),
            _ => default,
        };
        return layout.FixedSize > 0;
    }

    /// <summary>
    /// A SID at the start of <paramref name="bytes"/>: revision 1, at most <see cref="MaxSubAuthorities"/> sub-authorities and all
    /// of its 8 + 4 * count bytes present. For a mandatory label (S-1-16-RID) also the integrity level.
    /// </summary>
    private static bool TryReadSid(ReadOnlySpan<byte> bytes, out int size, out ProcessIntegrityLevel integrity)
    {
        size = 0;
        integrity = ProcessIntegrityLevel.Unknown;
        if (bytes.Length < SidHeaderSize || bytes[0] != 1 || bytes[1] > MaxSubAuthorities)
        {
            return false;
        }

        int count = bytes[1];
        int length = SidHeaderSize + (4 * count);
        if (bytes.Length < length)
        {
            return false;
        }

        size = length;
        if (count == 1 && bytes[2..SidHeaderSize].SequenceEqual(MandatoryLabelAuthority))
        {
            integrity = NativeProcessInfoReader.IntegrityFromRid(BinaryPrimitives.ReadUInt32LittleEndian(bytes[SidHeaderSize..]));
        }

        return true;
    }

    /// <summary>
    /// The UTF-16 text before the first zero code unit, looked for only at whole code units and within
    /// <see cref="MaxImageNameChars"/> characters. False for an empty name or a missing terminator (a dangling odd byte is never
    /// part of a code unit). Invalid UTF-16 becomes U+FFFD.
    /// </summary>
    private static bool TryReadNulTerminatedUtf16(ReadOnlySpan<byte> bytes, out string? text)
    {
        text = null;
        int units = Math.Min(bytes.Length / 2, MaxImageNameChars + 1); // the terminator may be unit 32767
        for (int i = 0; i < units; i++)
        {
            if (bytes[2 * i] != 0 || bytes[(2 * i) + 1] != 0)
            {
                continue;
            }

            if (i == 0)
            {
                return false; // an empty name tells nothing
            }

            text = Encoding.Unicode.GetString(bytes[..(2 * i)]);
            return true;
        }

        return false;
    }

    private readonly record struct Layout(int ParentOffset, int FixedSize, bool HasMandatoryLabel);
}
