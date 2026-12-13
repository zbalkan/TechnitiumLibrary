using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static partial class ResolverPolicyQualification
{
    // Test configured anchor identity independently of network availability.
    private static void ConditionalAnchorCase(bool strictSource, bool crossZone, bool mixedCase, bool viaProperty)
    {
        const string targetZone = "other.example.net";
        const string target = "www." + targetZone;
        DnsResourceRecord sourceKey = Key(strictSource ? DnssecAlgorithm.MLDSA44 : DnssecAlgorithm.ED25519, ChildZone);
        DnsResourceRecord targetKey = Key(DnssecAlgorithm.ED25519, targetZone);
        HierarchyClient client = new(new()
        {
            [(ChildZone, DnsResourceRecordType.DNSKEY)] = () => ProvenanceWire(SignedResponse(ChildZone, DnsResourceRecordType.DNSKEY, [sourceKey], sourceKey)),
            [(targetZone, DnsResourceRecordType.DNSKEY)] = () => ProvenanceWire(SignedResponse(targetZone, DnsResourceRecordType.DNSKEY, [targetKey], targetKey)),
            [(Host, DnsResourceRecordType.A)] = () =>
            {
                DnsResourceRecord address = new(crossZone ? target : Host, DnsResourceRecordType.A, DnsClass.IN, Ttl,
                    new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")));
                if (!crossZone)
                    return ProvenanceWire(SignedResponse(Host, DnsResourceRecordType.A, [address], sourceKey));
                DnsResourceRecord alias = new(Host, DnsResourceRecordType.CNAME, DnsClass.IN, Ttl, new DnsCNAMERecordData(target));
                return ProvenanceWire(new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false,
                    DnsResponseCode.NoError, [new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)],
                    [alias, Sign([alias], sourceKey), address, Sign([address], targetKey)]));
            }
        });
        void Configure(DnsResourceRecord key, bool upper)
        {
            string name = upper ? key.Name.ToUpperInvariant() : key.Name;
            DnsResourceRecord ds = Ds(key, name);
            if (viaProperty)
                client.TrustAnchors.Add(name, [ds]);
            else
                client.AddTrustAnchor(name, (DnsDSRecordData)ds.RDATA);
        }
        Configure(sourceKey, mixedCase && !crossZone);
        if (crossZone)
            Configure(targetKey, mixedCase);
        CheckOrderedAnswer(client, new(Host, DnsResourceRecordType.A, DnsClass.IN), true, crossZone ? 2 : 1);
    }

    internal static void RunConditionalAnchors(Action<string, Action> check)
    {
        foreach (bool strictSource in new[] { false, true })
        foreach (bool crossZone in new[] { false, true })
        foreach (bool mixedCase in new[] { false, true })
        foreach (bool viaProperty in new[] { false, true })
            check($"Conditional anchor: strict={strictSource}, cross-zone={crossZone}, mixed-case={mixedCase}, property={viaProperty}",
                () => ConditionalAnchorCase(strictSource, crossZone, mixedCase, viaProperty));

        foreach (bool viaProperty in new[] { false, true })
            check($"Conditional anchor: duplicate case identity, property={viaProperty}", () =>
            {
                DnsResourceRecord first = Key(DnssecAlgorithm.ED25519, ChildZone);
                DnsResourceRecord second = Key(DnssecAlgorithm.MLDSA44, ChildZone);
                HierarchyClient client = new(new());
                if (viaProperty)
                    _ = client.TrustAnchors;
                client.AddTrustAnchor(ChildZone, (DnsDSRecordData)Ds(first, ChildZone).RDATA);
                string upper = ChildZone.ToUpperInvariant();
                client.AddTrustAnchor(upper, (DnsDSRecordData)Ds(second, upper).RDATA);
                Require(client.TrustAnchors.Count == 1 && client.TrustAnchors[ChildZone].Count == 2,
                    "Case-equivalent anchor records did not form one RRset.");
            });
    }
}
