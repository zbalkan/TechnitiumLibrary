using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static partial class ResolverPolicyQualification
{
    private static void ConfigureOrderedAnchors(HierarchyClient client, DnsResourceRecord first, DnsResourceRecord second, bool reverse)
    {
        foreach (DnsResourceRecord key in reverse ? new[] { second, first } : new[] { first, second })
            client.AddTrustAnchor(key.Name, (DnsDSRecordData)Ds(key, key.Name).RDATA);
    }

    private static void CheckOrderedAnswer(HierarchyClient client, DnsQuestionRecord question, bool expectedSecure, int expectedRecords)
    {
        bool rejected = false;
        try
        {
            DnsDatagram response = client.ResolveAsync(question).GetAwaiter().GetResult();
            DnsResourceRecord[] records = response.Answer.Where(r => r.Type != DnsResourceRecordType.RRSIG).ToArray();
            Require(expectedSecure && response.RCODE == DnsResponseCode.NoError &&
                records.Length == expectedRecords && records.All(r => r.DnssecStatus == DnssecStatus.Secure),
                "Incorrect ordered response authentication.");
        }
        catch (DnsClientResponseDnssecValidationException)
        {
            rejected = true;
        }

        Require(rejected != expectedSecure, "Anchor or RR ordering changed the authentication decision.");
    }

    private static void OrderedNestedAnchor(bool strictParent, bool reverse, int signatures)
    {
        DnssecAlgorithm parentAlgorithm = strictParent ? DnssecAlgorithm.MLDSA44 : DnssecAlgorithm.ED25519;
        DnsResourceRecord parent = Key(parentAlgorithm);
        DnsResourceRecord child = Key(DnssecAlgorithm.MLDSA44, ChildZone);
        int parentQueries = 0, childQueries = 0;
        HierarchyClient client = new(new()
        {
            [(Zone, DnsResourceRecordType.DNSKEY)] = () =>
            {
                parentQueries++;
                return ProvenanceWire(SignedResponse(Zone, DnsResourceRecordType.DNSKEY, [parent], parent));
            },
            [(ChildZone, DnsResourceRecordType.DNSKEY)] = () =>
            {
                childQueries++;
                return ProvenanceWire(SignedResponse(ChildZone, DnsResourceRecordType.DNSKEY, [child], child));
            },
            [(Host, DnsResourceRecordType.A)] = () => ProvenanceWire(SignedResponse(Host, DnsResourceRecordType.A,
                [new(Host, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")))],
                signatures switch { 0 => [parent], 1 => [parent, child], _ => [child, parent] }))
        });
        ConfigureOrderedAnchors(client, parent, child, reverse);
        CheckOrderedAnswer(client, new(Host, DnsResourceRecordType.A, DnsClass.IN), signatures != 0, 1);
        Require(childQueries > 0 && parentQueries == 0, "Nested anchor selection retrieved the wrong trust boundary.");
    }

    private static void OrderedDelegationAnchor(bool strictParent, bool reverse, string scenario)
    {
        DnsResourceRecord parent = Key(strictParent ? DnssecAlgorithm.MLDSA44 : DnssecAlgorithm.ED25519);
        DnsResourceRecord child = Key(DnssecAlgorithm.MLDSA44, ChildZone);
        bool ds = scenario == "DS";
        bool parentSide = ds || scenario == "parent-NSEC";
        bool valid = scenario != "child-NSEC-ancestor";
        DnsResourceRecordType type = ds ? DnsResourceRecordType.DS : DnsResourceRecordType.NSEC;
        int parentQueries = 0, childQueries = 0;
        HierarchyClient client = new(new()
        {
            [(Zone, DnsResourceRecordType.DNSKEY)] = () =>
            {
                parentQueries++;
                return ProvenanceWire(SignedResponse(Zone, DnsResourceRecordType.DNSKEY, [parent], parent));
            },
            [(ChildZone, DnsResourceRecordType.DNSKEY)] = () =>
            {
                childQueries++;
                return ProvenanceWire(SignedResponse(ChildZone, DnsResourceRecordType.DNSKEY, [child], child));
            },
            [(ChildZone, type)] = () =>
            {
                DnsResourceRecord record = ds ? Ds(child, ChildZone) :
                    new(ChildZone, DnsResourceRecordType.NSEC, DnsClass.IN, Ttl,
                        new DnsNSECRecordData(parentSide ? "next.example.com" : Host,
                            parentSide ? [DnsResourceRecordType.NS, DnsResourceRecordType.DS, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG] :
                            [DnsResourceRecordType.SOA, DnsResourceRecordType.NS, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]));
                return ProvenanceWire(SignedResponse(ChildZone, type, [record], parentSide || !valid ? parent : child));
            }
        });
        ConfigureOrderedAnchors(client, parent, child, reverse);
        CheckOrderedAnswer(client, new(ChildZone, type, DnsClass.IN), valid, 1);
        Require(parentSide ? parentQueries > 0 && childQueries == 0 : childQueries > 0 && parentQueries == 0,
            "DS or NSEC authentication used the wrong side of the delegation.");
    }

    private static void OrderedCrossZone(bool reverseAnchors, bool reverseRecords, bool downgrade)
    {
        const string targetZone = "other.example.net";
        const string target = "www." + targetZone;
        DnsResourceRecord sourceKey = Key(DnssecAlgorithm.MLDSA44, ChildZone);
        DnsResourceRecord targetKey = Key(DnssecAlgorithm.MLDSA44, targetZone);
        DnsResourceRecord targetEd = Key(DnssecAlgorithm.ED25519, targetZone);
        HierarchyClient client = new(new()
        {
            [(ChildZone, DnsResourceRecordType.DNSKEY)] = () => ProvenanceWire(SignedResponse(ChildZone, DnsResourceRecordType.DNSKEY, [sourceKey], sourceKey)),
            [(targetZone, DnsResourceRecordType.DNSKEY)] = () =>
            {
                DnsResourceRecord[] keys = reverseRecords ? [targetEd, targetKey] : [targetKey, targetEd];
                return ProvenanceWire(SignedResponse(targetZone, DnsResourceRecordType.DNSKEY, keys, targetKey));
            },
            [(Host, DnsResourceRecordType.A)] = () =>
            {
                DnsResourceRecord alias = new(Host, DnsResourceRecordType.CNAME, DnsClass.IN, Ttl, new DnsCNAMERecordData(target));
                DnsResourceRecord[] addresses = [
                    new(target, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1"))),
                    new(target, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.2")))];
                DnsResourceRecord sig = Sign(addresses, downgrade ? targetEd : targetKey);
                if (reverseRecords)
                    Array.Reverse(addresses);
                // Keep CNAME chain order; reverse only records inside the A and DNSKEY RRsets.
                return ProvenanceWire(new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false,
                    DnsResponseCode.NoError, [new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)],
                    [alias, Sign([alias], sourceKey), .. addresses, sig]));
            }
        });
        ConfigureOrderedAnchors(client, sourceKey, targetKey, reverseAnchors);
        CheckOrderedAnswer(client, new(Host, DnsResourceRecordType.A, DnsClass.IN), !downgrade, 3);
    }

    internal static void RunAnchorOrdering(Action<string, Action> check)
    {
        foreach (bool strictParent in new[] { false, true })
        foreach (bool reverse in new[] { false, true })
        {
            foreach (int signatures in new[] { 0, 1, 2 })
                check($"Anchor order: nested parent strict={strictParent}, reversed={reverse}, signatures={signatures}",
                    () => OrderedNestedAnchor(strictParent, reverse, signatures));

            foreach (string scenario in new[] { "DS", "parent-NSEC", "child-NSEC", "child-NSEC-ancestor" })
                check($"Anchor order: {scenario}, parent strict={strictParent}, reversed={reverse}",
                    () => OrderedDelegationAnchor(strictParent, reverse, scenario));
        }

        foreach (bool reverseAnchors in new[] { false, true })
        foreach (bool reverseRecords in new[] { false, true })
        foreach (bool downgrade in new[] { false, true })
            check($"Anchor order: cross-zone CNAME, anchors reversed={reverseAnchors}, RRsets reversed={reverseRecords}, downgrade={downgrade}",
                () => OrderedCrossZone(reverseAnchors, reverseRecords, downgrade));
    }
}
