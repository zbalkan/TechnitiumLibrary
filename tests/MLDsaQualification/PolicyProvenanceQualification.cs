using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static partial class ResolverPolicyQualification
{
    // Round-trip fixture messages so no in-memory DNSSEC status can act as trust.
    private static DnsDatagram ProvenanceWire(DnsDatagram response)
    {
        using MemoryStream wire = new();
        response.WriteTo(wire);
        wire.Position = 0;
        DnsDatagram parsed = DnsDatagram.ReadFrom(wire);
        Require(parsed.ParsingException is null, "Provenance fixture failed wire decoding.");
        return parsed;
    }

    private static void QualifyForwardingProvenance(string mode)
    {
        DnsResourceRecord parent = Key(DnssecAlgorithm.ED25519);
        DnsResourceRecord ml = Key(DnssecAlgorithm.MLDSA44, ChildZone);
        DnsResourceRecord ed = Key(DnssecAlgorithm.ED25519, ChildZone);
        bool configured = mode.StartsWith("anchor-");
        bool strict = configured || mode is "authenticated-mixed" or "authenticated-mixed-classical-answer";
        bool invalidDS = mode is "forged-ad-corrupt" or "forged-ad-unsigned";
        bool classicalAnswer = mode is "authenticated-mixed-classical-answer" or "published-key-only" or "unsupported-digest" or "anchor-classical-answer" or "disabled-cache";
        bool expected = !invalidDS && !(strict && classicalAnswer);
        int dsRequests = 0;
        int childKeyRequests = 0;
        DnsCache cache = new();

        DnsResourceRecord[] ChildDS() => mode switch
        {
            "published-key-only" or "disabled-cache" => [Ds(ed, ChildZone)],
            "unsupported-digest" => [Ds(ed, ChildZone), WireDs(ChildZone, ((DnsDNSKEYRecordData)ml.RDATA).ComputedKeyTag, DnssecAlgorithm.MLDSA44, (DnssecDigestType)250)],
            _ => [Ds(ml, ChildZone), Ds(ed, ChildZone)]
        };

        DnsDatagram DsPacket(DnsResourceRecord[] records, bool ad, bool unsigned, bool corrupt)
        {
            DnsResourceRecord[] answer = unsigned ? records : [.. records, Sign(records, parent, corrupt: corrupt)];
            DnsDatagram packet = ProvenanceWire(new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, ad, false,
                DnsResponseCode.NoError, [new DnsQuestionRecord(ChildZone, DnsResourceRecordType.DS, DnsClass.IN)], answer));
            Require(packet.AuthenticData == ad, "Fixture AD bit changed during decoding.");
            return packet;
        }

        if (mode == "disabled-cache")
        {
            // Populate the real cache through the public unchecked resolver entry point,
            // not by assigning Secure or injecting a mock cache response.
            HierarchyClient uncheckedClient = new(new()
            {
                [(ChildZone, DnsResourceRecordType.DS)] = () => DsPacket([Ds(ml, ChildZone)], true, true, false)
            }) { Cache = cache, DnssecValidation = false };
            DnsDatagram uncheckedResponse = uncheckedClient.ResolveAsync(new DnsQuestionRecord(ChildZone, DnsResourceRecordType.DS, DnsClass.IN)).GetAwaiter().GetResult();
            Require(uncheckedResponse.Answer.Single(r => r.Type == DnsResourceRecordType.DS).DnssecStatus == DnssecStatus.Disabled,
                "Unchecked DS was not labelled Disabled.");
        }

        HierarchyClient client = new(new()
        {
            [(Zone, DnsResourceRecordType.DNSKEY)] = () => ProvenanceWire(SignedResponse(Zone, DnsResourceRecordType.DNSKEY, [parent], parent)),
            [(ChildZone, DnsResourceRecordType.DS)] = () =>
            {
                dsRequests++;
                return DsPacket(ChildDS(), invalidDS, mode == "forged-ad-unsigned", mode == "forged-ad-corrupt");
            },
            [(ChildZone, DnsResourceRecordType.DNSKEY)] = () =>
            {
                childKeyRequests++;
                DnsResourceRecord[] keys = [Key(DnssecAlgorithm.MLDSA44, ChildZone), Key(DnssecAlgorithm.ED25519, ChildZone)];
                return ProvenanceWire(SignedResponse(ChildZone, DnsResourceRecordType.DNSKEY, keys, ml, ed));
            },
            [(Host, DnsResourceRecordType.A)] = () => ProvenanceWire(SignedResponse(Host, DnsResourceRecordType.A,
                [new(Host, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")))],
                classicalAnswer ? ed : ml))
        }) { Cache = cache };

        if (configured)
            client.AddTrustAnchor(ChildZone, (DnsDSRecordData)Ds(ml, ChildZone).RDATA);
        else
            client.AddTrustAnchor(Zone, (DnsDSRecordData)Ds(parent).RDATA);

        bool rejected = false;
        try
        {
            DnsDatagram response = client.ResolveAsync(new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)).GetAwaiter().GetResult();
            Require(expected && response.RCODE == DnsResponseCode.NoError &&
                response.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus == DnssecStatus.Secure,
                "Unexpected authentication outcome.");
        }
        catch (Exception ex) when (ex.GetType().Name == "DnsClientResponseDnssecValidationException")
        {
            rejected = true;
        }

        Require(rejected != expected, "Unexpected provenance decision.");
        Require(configured ? dsRequests == 0 : dsRequests > 0, "Unexpected DS retrieval path.");
        Require(invalidDS ? childKeyRequests == 0 : childKeyRequests > 0,
            "Untrusted DS advanced to child DNSKEY retrieval, or valid path was not exercised.");
    }

    internal static void RunProvenance(Action<string, Action> check)
    {
        check("Policy provenance: DS from another class cannot authenticate a DNSKEY", () =>
        {
            DnsResourceRecord ml = Key(DnssecAlgorithm.MLDSA44);
            DnsResourceRecord wrongClass = Ds(ml, cls: DnsClass.CH);
            Require(!Requires([wrongClass]), "Wrong-class DS activated strict policy.");
            Require(Match([ml], [wrongClass], out _).Count == 0,
                "Wrong-class DS was used for DNSKEY authentication.");
        });

        foreach (string mode in new[]
        {
            "authenticated-mixed",
            "authenticated-mixed-classical-answer",
            "published-key-only",
            "unsupported-digest",
            "forged-ad-corrupt",
            "forged-ad-unsigned",
            "anchor-valid",
            "anchor-classical-answer",
            "disabled-cache"
        })
            check("Policy provenance: " + mode, () => QualifyForwardingProvenance(mode));
    }
}
