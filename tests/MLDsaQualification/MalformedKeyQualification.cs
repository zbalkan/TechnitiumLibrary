using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static partial class ResolverPolicyQualification
{
    // Construct the DNS response independently of the public-key constructor.
    // Header, question, compressed answer owner, type/class/TTL; RDLENGTH follows.
    private static byte[] MalformedKeyWire(byte[] raw)
    {
        byte[] prefix = Convert.FromHexString("000084000001000100000000076578616D706C6503636F6D0000300001C00C0030000100000E10");
        int length = raw.Length + 4;
        return [.. prefix, (byte)(length >> 8), (byte)length, 1, 0, 3, 18, .. raw];
    }

    private static DnsDatagram ParseKeyResponse(byte[] raw)
    {
        using MemoryStream stream = new(MalformedKeyWire(raw));
        DnsDatagram response = DnsDatagram.ReadFrom(stream);
        Require(response.ParsingException is null, "Structurally complete DNSKEY failed decoding: " + response.ParsingException);
        Require(response.Answer.Count == 1 && stream.Position == stream.Length, "DNSKEY answer was lost or incompletely consumed.");
        return response;
    }

    private static DnsResourceRecord MalformedKey(byte[] raw)
        => ParseKeyResponse(raw).Answer.Single();

    private static DnsResourceRecord CollidingMalformedKey(DnsResourceRecord valid)
    {
        ushort tag = ((DnsDNSKEYRecordData)valid.RDATA).ComputedKeyTag;
        // The fixed DNSKEY header contributes 0x0100 + 0x0312.
        // Two additional octets can produce the same folded checksum.
        int word = (tag - 0x0412 + 65535) % 65535;
        DnsResourceRecord malformed = MalformedKey([(byte)(word >> 8), (byte)word]);
        Require(((DnsDNSKEYRecordData)malformed.RDATA).ComputedKeyTag == tag, "Collision fixture did not match the valid key tag.");
        return malformed;
    }

    private static void CheckMalformedAuthentication(bool strict, bool validPath, bool classicalSignature)
    {
        DnsResourceRecord ml = Key(DnssecAlgorithm.MLDSA44);
        DnsResourceRecord ed = Key(DnssecAlgorithm.ED25519);
        DnsResourceRecord malformed = CollidingMalformedKey(ml);
        DnsResourceRecord[] keys = strict && !validPath ? [malformed, ed] : [malformed, ml, ed];
        DnsResourceRecord signature = Sign(keys, classicalSignature ? ed : ml);
        DnsResourceRecord[] ds = strict
            ? validPath ? [Ds(malformed), Ds(ml), Ds(ed)] : [Ds(malformed), Ds(ed)]
            : [Ds(ed)];
        bool expected = !strict || (validPath && !classicalSignature);

        // Sign the entire RRset, then parse the response again as received from the wire.
        using MemoryStream wire = new();
        KeyResponse(keys, signature).WriteTo(wire);
        wire.Position = 0;
        DnsDatagram parsed = DnsDatagram.ReadFrom(wire);
        Require(parsed.ParsingException is null, "Signed mixed DNSKEY response could not be decoded.");
        Require(parsed.Answer.Count == keys.Length + 1, "DNSKEY RRset changed on decoding.");
        FixtureClient client = new(parsed);
        Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
        bool rejected = false;
        try
        {
            IReadOnlyList<DnsResourceRecord> result = RetrieveKeys(ds, client, new DnsCache(), policy, new());
            Require(expected, "Unexpected successful DNSKEY authentication.");
            Require(result.Count(r => r.Type == DnsResourceRecordType.DNSKEY && r.DnssecStatus == DnssecStatus.Secure) == keys.Length,
                "The complete signed DNSKEY RRset was not authenticated.");
            Require(result.Any(r => r.Type == DnsResourceRecordType.DNSKEY &&
                ((DnsDNSKEYRecordData)r.RDATA).PublicKey.RawPublicKey.SequenceEqual(((DnsDNSKEYRecordData)malformed.RDATA).PublicKey.RawPublicKey)),
                "Malformed key was removed from the authenticated RRset.");
        }
        catch (Exception ex) when (ex.GetType().Name == "DnsClientResponseDnssecValidationException")
        {
            rejected = true;
        }

        Require(rejected != expected && client.Requests == 1, "Unexpected authentication or retrieval result.");
        Require(policy.ContainsKey(Zone) == expected, "Failed authentication established a zone policy.");
        if (expected)
            Require(policy[Zone] == strict, "Wrong zone policy established.");
    }

    internal static void RunMalformedKeys(Action<string, Action> check)
    {
        foreach (int length in new[] { 0, 1311, 1313 })
        {
            check("Malformed ML-DSA wire key: " + length + " bytes", () =>
            {
                byte[] raw = Enumerable.Range(0, length).Select(i => (byte)(i % 251)).ToArray();
                DnsDNSKEYRecordData data = (DnsDNSKEYRecordData)MalformedKey(raw).RDATA;
                DnssecPublicKey key = DnssecPublicKey.Parse(DnssecAlgorithm.MLDSA44, raw);
                Require(key.IsAlgorithmSupported, "Invalid instance changed algorithm support.");
                Require(!key.IsSignatureValid([1], new byte[2420], default), "Malformed key verified a signature.");
                Require(data.Algorithm == DnssecAlgorithm.MLDSA44 && data.PublicKey.IsAlgorithmSupported &&
                    data.PublicKey.RawPublicKey.SequenceEqual(raw), "Malformed wire key was not preserved.");
                Require(!data.PublicKey.IsSignatureValid([1], new byte[2420], default), "Parsed malformed key verified a signature.");
                using MemoryStream roundTrip = new();
                data.WriteTo(roundTrip);
                byte[] original = MalformedKeyWire(raw);
                Require(roundTrip.ToArray().SequenceEqual(original.AsSpan(original.Length - raw.Length - 6).ToArray()),
                    "DNSKEY RDATA round trip changed the original bytes.");
            });
        }

        check("Malformed ML-DSA wire key: valid-length control", () =>
        {
            DnsResourceRecord valid = Key(DnssecAlgorithm.MLDSA44);
            DnsDNSKEYRecordData original = (DnsDNSKEYRecordData)valid.RDATA;
            DnsResourceRecord parsed = MalformedKey(original.PublicKey.RawPublicKey);
            DnsDNSKEYRecordData data = (DnsDNSKEYRecordData)parsed.RDATA;
            Require(data.ComputedKeyTag == original.ComputedKeyTag &&
                data.PublicKey.RawPublicKey.SequenceEqual(original.PublicKey.RawPublicKey), "Valid wire key changed.");
            DnsResourceRecord[] records = Mx();
            Validate(records, [Sign(records, valid)], [parsed], Policy(true), true);
        });

        check("Malformed ML-DSA wire key: truncated RDATA rejected", () =>
        {
            using MemoryStream wire = new(MalformedKeyWire(new byte[1312])[..^1]);
            DnsDatagram response = DnsDatagram.ReadFrom(wire);
            Require(response.ParsingException is EndOfStreamException, "Truncated DNSKEY RDATA did not produce the existing framing error.");
        });

        check("Malformed ML-DSA wire key: DNSSEC-disabled retrieval", () =>
        {
            byte[] raw = [1, 2, 3];
            HierarchyClient client = new(new() { [(Zone, DnsResourceRecordType.DNSKEY)] = () => ParseKeyResponse(raw) });
            client.DnssecValidation = false;
            DnsDatagram response = client.ResolveAsync(new DnsQuestionRecord(Zone, DnsResourceRecordType.DNSKEY, DnsClass.IN)).GetAwaiter().GetResult();
            Require(response.ParsingException is null && response.RCODE == DnsResponseCode.NoError &&
                response.Answer.Single().RDATA is DnsDNSKEYRecordData data && data.PublicKey.RawPublicKey.SequenceEqual(raw),
                "Unchecked DNSKEY retrieval lost the wire key.");
        });

        check("Malformed ML-DSA wire key: classical DS and classical signature",
            () => CheckMalformedAuthentication(false, true, true));
        check("Malformed ML-DSA wire key: strict DS and valid ML-DSA signature",
            () => CheckMalformedAuthentication(true, true, false));
        check("Malformed ML-DSA wire key: strict DS and classical-only signature",
            () => CheckMalformedAuthentication(true, true, true));
        check("Malformed ML-DSA wire key: matching malformed DS and ML-DSA signature",
            () => CheckMalformedAuthentication(true, false, false));
        check("Malformed ML-DSA wire key: matching malformed DS and classical signature",
            () => CheckMalformedAuthentication(true, false, true));

        foreach (bool reversed in new[] { false, true })
        {
            check("Malformed ML-DSA wire key: key-tag collision, reversed=" + reversed, () =>
            {
                DnsResourceRecord valid = Key(DnssecAlgorithm.MLDSA44);
                DnsResourceRecord malformed = CollidingMalformedKey(valid);
                DnsResourceRecord[] records = Mx();
                DnsResourceRecord[] keys = reversed ? [valid, malformed] : [malformed, valid];
                Validate(records, [Sign(records, valid)], keys, Policy(true), true);
            });
        }
    }
}
