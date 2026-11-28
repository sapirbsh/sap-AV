using System.Buffers.Binary;
using System.Text;
using SapAV.Core.Processes;
using SapAV.Engine.Processes;

namespace SapAV.Engine.Tests.Processes;

/// <summary>
/// E8 CI fix: the raw Kernel-Process ProcessStart parser (TraceEvent can't size the v3+ MandatoryLabel SID, so ImageName is read
/// from the bytes). Payloads are built here field by field from the provider manifest, independently of the parser's offsets.
/// The bytes are untrusted (anyone can log under the provider GUID): bad input must give Malformed, never an exception.
/// </summary>
public sealed class KernelProcessStartPayloadTests
{
    private const int Pid = 4242;
    private const int Parent = 777;
    private const string CmdPath = @"\Device\HarddiskVolume3\Windows\System32\cmd.exe";
    private static readonly DateTimeOffset T0 = new(2026, 11, 18, 9, 0, 0, TimeSpan.Zero);

    /// <summary>S-1-16-12288, the High mandatory label (one sub-authority).</summary>
    private static readonly byte[] HighLabel = Sid(16, 0x3000);

    [Fact]
    public void V4_ReadsTheNameAfterTheMandatoryLabel_AndItsIntegrityLevel()
    {
        var fields = KernelProcessStartPayload.Parse(Start(4, HighLabel, Utf16z(CmdPath)), 4, Pid, Parent);

        Assert.Equal(new KernelProcessStartFields(KernelProcessRawStatus.Parsed, CmdPath, ProcessIntegrityLevel.High), fields);
    }

    [Fact]
    public void V3_SizesTheSidFromItsSubAuthorityCount()
    {
        // S-1-5-32-544 has two sub-authorities and is no mandatory label: the name parses, the integrity stays unknown.
        var fields = KernelProcessStartPayload.Parse(Start(3, Sid(5, 32, 544), Utf16z(CmdPath)), 3, Pid, Parent);

        Assert.Equal(new KernelProcessStartFields(KernelProcessRawStatus.Parsed, CmdPath), fields);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void OlderVersions_HaveTheNameRightAfterTheFixedFields(int version)
    {
        var fields = KernelProcessStartPayload.Parse(Start(version, null, Utf16z(CmdPath)), version, Pid, Parent);

        Assert.Equal(new KernelProcessStartFields(KernelProcessRawStatus.Parsed, CmdPath), fields);
    }

    [Fact]
    public void EveryTruncation_BeforeTheNamesTerminator_IsMalformed()
    {
        byte[] payload = Start(4, HighLabel, Utf16z(CmdPath), trailingFields: false); // ends right after the terminator

        for (int length = 0; length < payload.Length; length++)
        {
            Assert.Equal(KernelProcessRawStatus.Malformed, KernelProcessStartPayload.Parse(payload.AsSpan(0, length), 4, Pid, Parent).Status);
        }

        Assert.Equal(KernelProcessRawStatus.Parsed, KernelProcessStartPayload.Parse(payload, 4, Pid, Parent).Status);
    }

    [Theory]
    [InlineData(1, 16)]  // one more than SID_MAX_SUB_AUTHORITIES
    [InlineData(1, 255)]
    [InlineData(2, 1)]   // not revision 1
    public void InvalidSid_IsMalformed_EvenWhenEveryByteItClaimsIsPresent(byte revision, byte subAuthorities)
    {
        var sid = new byte[8 + (4 * subAuthorities)];
        sid[0] = revision;
        sid[1] = subAuthorities;
        sid[7] = 16;

        var fields = KernelProcessStartPayload.Parse(Start(4, sid, Utf16z(CmdPath)), 4, Pid, Parent);

        Assert.Equal(new KernelProcessStartFields(KernelProcessRawStatus.Malformed), fields);
    }

    [Fact]
    public void SidWithFifteenSubAuthorities_IsTheLargestAccepted()
    {
        var sid = Sid(5, [.. Enumerable.Range(1, KernelProcessStartPayload.MaxSubAuthorities).Select(i => (uint)i)]);

        var fields = KernelProcessStartPayload.Parse(Start(4, sid, Utf16z(CmdPath)), 4, Pid, Parent);

        Assert.Equal(new KernelProcessStartFields(KernelProcessRawStatus.Parsed, CmdPath), fields);
    }

    [Fact]
    public void NameWithoutNulTerminator_OrEmpty_IsMalformed()
    {
        byte[] unterminated = Start(4, HighLabel, Encoding.Unicode.GetBytes(CmdPath), trailingFields: false);
        Assert.Equal(KernelProcessRawStatus.Malformed, KernelProcessStartPayload.Parse(unterminated, 4, Pid, Parent).Status);

        Assert.Equal(KernelProcessRawStatus.Malformed, KernelProcessStartPayload.Parse(Start(1, null, [0, 0]), 1, Pid, Parent).Status);
    }

    [Fact]
    public void OddByteLength_ALoneTrailingZeroByteIsNoTerminator()
    {
        byte[] name = [.. Encoding.Unicode.GetBytes("cmd.exe"), 0];

        var fields = KernelProcessStartPayload.Parse(Start(1, null, name, trailingFields: false), 1, Pid, Parent);

        Assert.Equal(KernelProcessRawStatus.Malformed, fields.Status);
    }

    [Fact]
    public void TheTerminator_IsAWholeZeroCodeUnit_NotTwoZeroBytesAcrossCharacters()
    {
        // U+0041 then U+4200 (bytes 41 00 00 42: the middle two are zero), then the real terminator.
        byte[] name = [0x41, 0x00, 0x00, 0x42, 0x00, 0x00];

        var fields = KernelProcessStartPayload.Parse(Start(1, null, name, trailingFields: false), 1, Pid, Parent);

        Assert.Equal("A䈀", fields.ImageName);
    }

    [Fact]
    public void InvalidUtf16_BecomesReplacementCharacters()
    {
        byte[] name = [0x00, 0xD8, 0x41, 0x00, 0x00, 0x00]; // a lone high surrogate, then 'A'

        Assert.Equal("�A", KernelProcessStartPayload.Parse(Start(1, null, name), 1, Pid, Parent).ImageName);
    }

    [Fact]
    public void Names_AreReadUpToTheExtendedPathLimit_AndNoFurther()
    {
        string longest = @"\" + new string('a', KernelProcessStartPayload.MaxImageNameChars - 1);

        Assert.Equal(longest, KernelProcessStartPayload.Parse(Start(1, null, Utf16z(longest)), 1, Pid, Parent).ImageName);
        Assert.Equal(KernelProcessRawStatus.Malformed, KernelProcessStartPayload.Parse(Start(1, null, Utf16z(longest + "a")), 1, Pid, Parent).Status);
    }

    [Theory]
    [InlineData(4, Pid + 1, Parent)]
    [InlineData(4, Pid, Parent + 1)]
    [InlineData(1, Pid, Parent + 1)]
    public void IdsThatDifferFromTheDecodedOnes_AreAMismatch_AndGiveNothing(int version, int decodedPid, int decodedParent)
    {
        byte[] payload = Start(version, version >= 3 ? HighLabel : null, Utf16z(CmdPath));

        var fields = KernelProcessStartPayload.Parse(payload, version, decodedPid, decodedParent);

        Assert.Equal(new KernelProcessStartFields(KernelProcessRawStatus.IdMismatch), fields);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(-1)]
    public void UnknownVersions_AreNeverParsedWithAGuessedLayout(int version) =>
        Assert.Equal(KernelProcessRawStatus.UnknownVersion, KernelProcessStartPayload.Parse(Start(4, HighLabel, Utf16z(CmdPath)), version, Pid, Parent).Status);

    [Fact]
    public void CompleteStart_FillsAMissingName_AndTheIntegrity_FromThePayload()
    {
        var record = new KernelProcessRecord(ProcessEventKind.Started, Parent, Pid, Parent, T0, 1, null, T0);

        var completed = KernelProcessStartPayload.CompleteStart(record, 4, () => Start(4, HighLabel, Utf16z(CmdPath)));

        Assert.Equal(record with { ImageName = CmdPath, IntegrityLevel = ProcessIntegrityLevel.High, RawPayloadStatus = KernelProcessRawStatus.Parsed },
            completed);
    }

    [Fact]
    public void CompleteStart_OnAnIdMismatch_LeavesTheNameMissing_AndMarksTheRecord()
    {
        var record = new KernelProcessRecord(ProcessEventKind.Started, Parent, Pid + 1, Parent, T0, 1, string.Empty, T0);

        var completed = KernelProcessStartPayload.CompleteStart(record, 4, () => Start(4, HighLabel, Utf16z(CmdPath)));

        Assert.Equal(record with { RawPayloadStatus = KernelProcessRawStatus.IdMismatch }, completed);
    }

    [Fact]
    public void CompleteStart_NeverReadsThePayload_ForADecodedName_AStop_OrMissingDecodedIds()
    {
        KernelProcessRecord[] unchanged =
        [
            new(ProcessEventKind.Started, Parent, Pid, Parent, T0, 1, CmdPath, T0), // TraceEvent decoded the name
            new(ProcessEventKind.Stopped, Pid, Pid, null, T0, null, null, T0, 0),   // a stop has no SID before its name
            new(ProcessEventKind.Started, Parent, Pid, null, T0, 1, null, T0),      // no decoded parent to check the bytes against
            new(ProcessEventKind.Started, Parent, null, Parent, T0, 1, null, T0),   // no decoded PID (the mapper rejects it anyway)
        ];

        foreach (var record in unchanged)
        {
            Assert.Same(record, KernelProcessStartPayload.CompleteStart(record, 4, () => throw new InvalidOperationException("payload read")));
        }
    }

    /// <summary>A ProcessStart payload of <paramref name="version"/>, packed little-endian, field by field as in the manifest.</summary>
    private static byte[] Start(int version, byte[]? label, byte[] imageName, bool trailingFields = true)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);
        writer.Write(Pid);                            // ProcessID
        if (version >= 3)
        {
            writer.Write(0x0000_0042_0000_0001UL);    // ProcessSequenceNumber
        }

        writer.Write(T0.ToFileTime());                // CreateTime
        writer.Write(Parent);                         // ParentProcessID
        if (version >= 3)
        {
            writer.Write(0x0000_0042_0000_0002UL);    // ParentProcessSequenceNumber
        }

        writer.Write(1);                              // SessionID
        if (version >= 1)
        {
            writer.Write(0x10u);                      // Flags
        }

        if (version >= 3)
        {
            writer.Write(3u);                         // ProcessTokenElevationType
            writer.Write(1u);                         // ProcessTokenIsElevated
            writer.Write(label!);                     // MandatoryLabel (win:SID)
        }

        writer.Write(imageName);                      // ImageName
        if (trailingFields && version >= 2)
        {
            writer.Write(0x0001_ABCDu);               // ImageChecksum
            writer.Write(0x5F5E_1000u);               // TimeDateStamp
            writer.Write((ushort)0);                  // PackageFullName ""
            writer.Write((ushort)0);                  // PackageRelativeAppId ""
        }

        if (trailingFields && version >= 4)
        {
            writer.Write(0u);                         // SecurityMitigations
        }

        writer.Flush();
        return stream.ToArray();
    }

    /// <summary>A binary SID: revision 1, the identifier authority's last byte, the sub-authorities (little-endian).</summary>
    private static byte[] Sid(byte authority, params uint[] subAuthorities)
    {
        var sid = new byte[8 + (4 * subAuthorities.Length)];
        sid[0] = 1;
        sid[1] = (byte)subAuthorities.Length;
        sid[7] = authority;
        for (int i = 0; i < subAuthorities.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(sid.AsSpan(8 + (4 * i)), subAuthorities[i]);
        }

        return sid;
    }

    private static byte[] Utf16z(string text) => [.. Encoding.Unicode.GetBytes(text), 0, 0];
}
