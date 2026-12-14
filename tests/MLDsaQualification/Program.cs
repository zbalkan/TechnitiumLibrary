using System.Security.Cryptography;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

// Published, independent DNSSEC example: draft-westerbaan-dnssec-mldsa-04, section 6.
// Source blob: 37f3340ae23397ee7981ad5c3c73d30b90592510.
// https://datatracker.ietf.org/doc/html/draft-westerbaan-dnssec-mldsa-04#section-6
byte[] publicKey = Convert.FromBase64String("""
17K0clSq4NtF55MNSpjSyX2PE5fReJ2voXAksxbpvslPyZRtQvGbeadBO7qjPnFJy0LtURVpOsBB
+suYit61/g4dhjEYSZW1ksOX0ilOLhT5CqQUujgmiZrEP0zMrLwm6agyuVEY1ctDPL75ZgsAE44I
F/YediyidMNq1VTrIqrBFi5KsBrLoeOMTv2PgLZbMz0PcuVd/nHOnB67mInnxWEGwP1zgDoq7P6v
3teqPLLO2lTRK9jNNqeM+XWUO0er0l6ICsRS5XQu0ejRqCr6huWQx1jBWuTShA2SvKGlCQ9ASWWX
/KfYuVE/GhvabpUKqpjeRnUH1KT1pPBZkhZYLDVy9i7aiQWrNYFnDEoCd3oz4Mpylf2PT/bRoKOn
aD1l9fX3/GDaAj6CbF+SFEwC99G6EHWYdVPqk2f8122ZC3+pnNRa/biDbUPkWfUYffBYR5cJoB6m
g1k1+nBGCZDNPcG6QBupS6sd3kGsZ6szGdysoGBI1MTu8n7hOpwX0FOPQw8tZC3CQVZg3niHfY2K
vHJSOXjAQuQoX0MZhGxEEmJCl2hEwQ5Va6IVtacZ5Z0MayqW05hZBx/cws3nUkp77a5U6FsxjoVO
j+Ky8+36yXGRKCcKr9HlBEw6T9r9n/MfkHhLjo5FlhRKDa9YZRHT2ZYrnqla8Ze05fxg8rHtFd46
W+9fib3HnZEFHZsoFudPpUUx79wcvnTUSIV/R2vNWPIcC2U7O3ak4HamVZowJxhVXMY/dIWaq6uS
XwI4YcqM0Pe62yhx9n1VMm10URNa1F9KG6aRGPuyyKMO7JOS7z+XcGbJrdXHEMxkexUU0hfZWMcB
fD6Q/SDATmdLkEhuk3CjGgAdMvRzl55JBnSefkd/oLdFCPil8jeDErg8Jb04jKCw//dHi69CtxZn
7arJfEaxKWQ+WG5bBVoMIRlG1PNuZ1vtWGD6BCoxXZgmFk1qkjfDWl+/SVSQpb1N8ki5XEqud4S2
BWcxZqxCRbW0sIKgnpMj5i8geMW3Z4NEbe/XNq06NwLUmwiYRJAKYYMzl7xEGbMNepegs4fBkRR0
xNQbU+Mql3rLbw6nXbZbs55Z5wHnaVfe9vLURVnDGncSK1IE47XCGfFoixTtC8C4AbPm6C3NQ+nA
6fQXRM2YFb0byIINi7Ej8E+s0bG2hd1aKxuNu/PtkzZw8JWhgLTxktCLELj6u9/MKyRRjjLuoKXg
yQTKhEeACD87DNLQuLavZ7w1W5SUAl3HsKePqA46Lb/rUTKIUdYHgZjpSTZRrnh+wCUfkiujDp9R
32Km1yeEzz3SBTkxdt+jJKUSvZSXCjbdNKUUqGeR8Os28BRbCatkZRtKAxOymWEaKhxIiRYnWYdo
oxFAYLpEQ0ht9RUioc6IswmFwhb45u0XjdVnswSg1Mr7qIKig0LxepqiauWNtjAIPSw1j99WbD9d
YqQoVnvJ6ozpXKoPNUdLC/qPM5olCrTfzyCDvo7vvBBV4Y/hU3DuyyYFZtg/8GshGq7EPKKbVMzQ
D4gVokZe8LRlFcx+QfMSTwnv/3OTCatYspoUWaALzlA46TjJZ49y6w5O5f2q5m2fhXP8l/xCtJWf
S/i2HXhDPoawM11ukZHE2L9IezkFwQjP1qwksM633LfPUfhNDtaHuV6uscUzwG8NlwI9kqcIJYN7
Wbpst9TlawqHwgOGKujzFbpZJejt76Z5NpoiAnZhUfFqll+fgeznbMBwtVhp5NuXhM8FyDCzJCyD
Eg==
""");
byte[] signature = Convert.FromBase64String("""
kdySHzwB7NftjQSAF7snCeKau3NoqpLNg16h/eHZV8L3Zpi30lkRyiS4FLMMZqTjzbf1A/bShg4q
ZpYlnfqXN8uqFWF9GEEJOgte1CFdF4GC05gEBU88KryfnGAcpXKafw9htDxZrqmqVSWN+1guW7Hy
UUFo1IuWTnZKuhZptDJkq+Ml+5ZHy4p+2Tdwk8MH7tJlTYk/UVaM1wIXPB2YgJ++kD0zhys5c38r
ztcaOmMXt6ejyAEY37Dc1Z/KsrRQZWv+XZ/CTliuh+dGJHoGuTm5KwS0us884ukWNC/wIU/SdlGo
BDVXsT163Tr6lTf8pJ4xixcKIN8nsKSFxP9j+AbaN5SofIAvp4LGIFLgMKsRV/cqeYo8PegVD2Eh
AQ2/HVTO3uO8vlqLK7nWVVK2+2aYKIL2EqzjhRYKU5DhMwS9ZgbG0niszGXpvZcNcOyABXysdVua
DjnUuamYVACOUrV786LNmt8IWDnXWoPPMErPk5vNyHq6+ZHg79UeZpSzx0Ae/1aIfi2WEta9Or5s
GItBn6vFWi9kJRuhuoMIXf9CLBV/LHL/PIenBxXSnr2Owg54AuSN2tmk2lDy8BfKzzvxTOoKXx4e
do96Xv6QWASAxO9JmyEvhnF3SBI6HG3fn2+k8rgJLIHpsr4pZhMh4/SQWaojxt51nEIFi1bl7P6s
AmCdMP81LSNx05hIkKcPeO33hA2VSDO7GzOEsnBOzbhUX9gbFr3aNV/Wrbs/cZMAL1I0IKG20jkm
EfZ9PeKN0hXCxHJo4hPFL2mm9ciGpuXS7oN8f7YublNTwRY8b4plScVICpyBT5UDOgezR9/+Dnkl
L0fzIORMTRnpD1hq4BqZMgNMwvczFg3DrSLQP/cBiKLn3toJrkSuU9aXodEqW3lhRdMvDUqTtHgM
Kas5velmabpENAbixiB8n5zoENnMLV6w/13a+yOTT2WUvESgHqF92FfQMdQl36noyewmjUFZopir
CGV6AkebdVsTY27DtYkGWamLXcm3w2d6AYV/LssvyK/Jlnw/E7YRJWkO+8PvHA2tvfQSr8fNC4ll
/KHdwr8d0Q8spPcOHMMui20XDYeprPmp64hSt4IBuiQusdm3SQsWjQvaUsg8sykZd24S/wNQiGsw
XaoG6oWYYCZupfvGc0sgb+9qxZU5fSAYKwx5LjYajruvQ5flebAtrUdLuPbGMb2I7Z8c4IvDmbA6
ljqMK60w1XI+wU7jSWzoEaiIeAUR1aT925KFMEhmFG3kTr5ZPI57wM7pEI9jBME80lu7D3f4z++i
cSHSJ5YNa/+kp7eSIT94m4Tj7nelmN0WnKFgzGZKnuiDGJew5FFnfB0qfvqUNUPt1rVaIr7rzBBL
4j8WQHqOo17A+0pnIqKTe1Z8MxFnPwP1eWHa3T/7JeEPSD5JFOpEWxs12twxTC42BrTCckSmrfmk
sfxmJa0mfflaOPHkjahTprrItJzG1efHYCu5nP5rsclZF0hDOR1OZrgK2IhnG1VotIPB4+/+70+u
D0qcqY3L2yonxFlQS8sEmMcXi9xQTxdFG4NOk/TQG50Oly1tRp9UoLjwTDtlIjh71Lz9lajbAabV
4WtIvd7cwaREO0kFAtzIgfJRVMasWvUo6e93qQBThzvkCNs8ngsa0jXJL1HrERP+qkiULCDMr19F
VimWmIzLCkR9pg9WWjruY5krgdVbINUqjsyyGriPEhy2JneNWdOdFoAwkWtGbIpQhHs2bLHpG9xP
PF+ElqLmjNa76BhXv4caurHYn7K0m4NMVgDywGXoh0OGe/PoXQ4gHt7EbHgbCQO9V8+/1+MWw9Zr
U6btOGJ2JVXeyRXYyJarn+cnPL1nWOlq7bMD3mazOTNZPc5UENSvDL51hmd3WD71i2u9btqIzjnm
SxggPHRsVcOaGXHM3aUJnrDtwi1EY7THlJatS+ItjWQMCDh8g/4LF9S2UWGFc21MimswWvgh1jB/
4hYI9C8PSCpAeV26dXoANntR/lLms42488dVJ1wyNGjaNNX1itiqFYsNUn3LyT3TdVUgBwkfzO1I
4UnhDIbsHJWbs7Dl/52Ei4MbpPJXnL1gMNc6SD1EkT1CeY9fesHF20wr8tb7V+qPO2TCE26syB9l
Z41OSOYgqPYK/OHyoLedQmTOFls0QMj2F0bks3pJm/TDDMEuUdhulPatnZBNIXexqNImQUFyipcJ
9W5KnD6Wr5+jyULyVBQRpWPzipfPFACb5d5lWPtrvh4kurYt3sSdUy+WJKuYb1roxXTZJqP0QDgn
VEYL5nJnxqSRD9fx7HMRHXODkVioBFmSUgwP5XBljn/YpIgG8Ix42hyKMCtiyv1gIY3/m8cfHyj5
I6xcDHUTZHyM9+KSZeipf6wUnngoZuYzP9N3Nozo8LI+w3Mo6s/VjhmsALOYcus720s0MQY5prhk
cZYUvgv9YL9R+1Fm7Kxy3cjpnGqyWwxN6YmNw/f6C+21Dlex7+09o2ygi0M1NEZZ0FhdaBmxVxtS
jbBm3uKu9taW0zO534HXlifFkxf6GhboxbGdm1yekVIjDLnC+iodQyLwIi0vvc435Xk4GRBs8D5P
xf3vT3tgPy5sDXbJ3lT58MekKdT/HobugDOdu0ltGenFjnKFhdJudvQ/FFjqJk1HYnjxxdP3QYKl
SHOv2ADtRqgI0VHLJmECOifYr90uWml1uzaUzK0XTulm8fn6lfpF3EWJYSsq1iXQWuiRw9u6dxiS
02+c4Z8Nzumoh48W+z0GFy+qClyhqdedA6k3WZIJi919e5b24mj5rqzcgrA6KMqnTJDKh2cuoKC1
fI88w774co0XPDyg+v/RD2ET1fquDGHjeVyVBsknNZQ5lwvLeAy/uH+Ql5qECQ9WCIJPydZZhB90
6hkHZ+vch1fG+vhgMtoXhtZ4UXzQwbJBL/4wxtOau3IgWGkJEImJPK3KE+7phfn5YmGSjVCp8o1t
2QxpwJ1ZPBuTrUWy15gruIP8e415f0UPUZjFG+p6JqsUzaBzgZvAg9nY/vHEC0sXuC7lnqmDxr8L
U9JMD77XrBccXMP199d/10bJW8TH+yzqE4syjdUPEalQnwP/fh9us92eSdv50vr0/KPhzfWzcRwW
FxofS15zlJe3xNj+BAURHCApKjBkh5emuLy+w9zn6vn6/QsbXWp6hZWcoLO6ytLf6/H+DhguNzs/
VFVbg5SXo62wztPoAAAAAAAAAAAAAA0jNEY=
""");

const string owner = "example.com";
const uint ttl = 3600;
const ushort tag = 59829;
const DnssecAlgorithm algorithm = DnssecAlgorithm.MLDSA44;

int passed = 0;
int failed = 0;
void Check(string name, Action test)
{
    try
    {
        test();
        passed++;
        Console.WriteLine("PASS " + name);
    }
    catch (Exception ex)
    {
        failed++;
        Console.Error.WriteLine("FAIL " + name + ": " + ex);
    }
}

static void Require(bool condition, string message)
{
    if (!condition)
        throw new InvalidOperationException(message);
}

if (args.Contains("--crypto-parameter-qualification"))
{
    ResolverPolicyQualification.RunCryptographicParameters(Check);
    Console.WriteLine($"ML-DSA qualification: {passed} passed, {failed} failed.");
    return failed == 0 ? 0 : 1;
}

if (args.Contains("--malformed-key-qualification"))
{
    ResolverPolicyQualification.RunMalformedKeys(Check);
    Console.WriteLine($"ML-DSA malformed-key qualification: {passed} passed, {failed} failed.");
    return failed == 0 ? 0 : 1;
}

DnssecPublicKey verifier = DnssecPublicKey.Parse(algorithm, publicKey);
DnsDNSKEYRecordData dnskey = new((DnsDnsKeyFlag)257, 3, algorithm, verifier);
DnsRRSIGRecordData rrsig = new(DnsResourceRecordType.MX, algorithm, 2, ttl, 1440021600, 1438207200, tag, owner, signature);
DnsResourceRecord[] rrset = [new(owner, DnsResourceRecordType.MX, DnsClass.IN, ttl, new DnsMXRecordData(10, "mail.example.com"))];

// RFC 4034 section 3.1.8.1: independently specified canonical bytes.
byte[] expectedInput = Convert.FromHexString("000F120200000E1055D4FC6055B94CE0E9B5076578616D706C6503636F6D00076578616D706C6503636F6D00000F000100000E100014000A046D61696C076578616D706C6503636F6D00");

Check("Algorithm registration and key dispatch", () =>
{
    Require((byte)algorithm == 18 && verifier is DnssecMldsaPublicKey && verifier.IsAlgorithmSupported, "Unexpected algorithm or key representation.");
    Require(DnsDSRecordData.IsDnssecAlgorithmSupported(algorithm), "Algorithm is not supported by DS processing.");
    Require(publicKey.Length == 1312 && signature.Length == 2420, "Incorrect fixture lengths.");
});

Check("Published key tag", () => Require(dnskey.ComputedKeyTag == tag, "Key tag differs from the draft."));

Check("Published SHA-256 DS", () =>
{
    byte[] expected = Convert.FromHexString("812cb1a22af04380e2f72d91c06c14eb1a918cf30037a8a9c67497e9264b4bfa");
    DnsDSRecordData ds = dnskey.CreateDS(owner, DnssecDigestType.SHA256);
    Require(ds.KeyTag == tag && ds.Algorithm == algorithm && ds.DigestType == DnssecDigestType.SHA256 && ds.Digest.SequenceEqual(expected), "DS differs from the draft.");
    Require(dnskey.IsDnsKeyValid("EXAMPLE.COM", ds), "Case-insensitive owner matching failed.");
    Require(!dnskey.IsDnsKeyValid("other.example.com", ds), "Digest accepted the wrong owner.");
});

Check("Canonical signing input", () =>
{
    Require(DnsRRSIGRecordData.TryGetRRSetHash(rrsig, rrset, out byte[] input, out _), "Canonicalisation failed.");
    Require(input.SequenceEqual(expectedInput), "Canonical input differs from RFC 4034 representation.");
});

Check("Published ML-DSA signature", () =>
{
    // The historical timestamps in the published vector are deliberately retained.
    // Test the primitive separately from live RRSIG validity-window enforcement.
    Require(verifier.IsSignatureValid(expectedInput, signature, default), "Published signature did not verify.");
});

Check("Modified signature", () =>
{
    byte[] changed = (byte[])signature.Clone();
    changed[0] ^= 1;
    Require(!verifier.IsSignatureValid(expectedInput, changed, default), "Modified signature accepted.");
});

Check("Modified message", () =>
{
    byte[] changed = (byte[])expectedInput.Clone();
    changed[^1] ^= 1;
    Require(!verifier.IsSignatureValid(changed, signature, default), "Modified message accepted.");
});

Check("Incorrect signature lengths", () =>
{
    foreach (int length in new[] { 0, 2419, 2421 })
        Require(!verifier.IsSignatureValid(expectedInput, new byte[length], default), "Incorrect signature length accepted: " + length);
});

Check("DNSKEY wire round trip", () =>
{
    DnsResourceRecord record = new(owner, DnsResourceRecordType.DNSKEY, DnsClass.IN, ttl, dnskey);
    using MemoryStream stream = new();
    record.WriteTo(stream);
    stream.Position = 0;
    DnsResourceRecord parsed = new(stream);
    Require(parsed.RDATA is DnsDNSKEYRecordData parsedKey && parsedKey.Algorithm == algorithm && parsedKey.ComputedKeyTag == tag && parsedKey.PublicKey.RawPublicKey.SequenceEqual(publicKey), "DNSKEY round trip changed key material.");
    Require(stream.Position == stream.Length, "DNSKEY parser left unread bytes.");
});

Check("RRSIG wire round trip", () =>
{
    DnsResourceRecord record = new(owner, DnsResourceRecordType.RRSIG, DnsClass.IN, ttl, rrsig);
    using MemoryStream stream = new();
    record.WriteTo(stream);
    stream.Position = 0;
    DnsResourceRecord parsed = new(stream);
    Require(parsed.RDATA is DnsRRSIGRecordData parsedSig && parsedSig.Algorithm == algorithm && parsedSig.KeyTag == tag && parsedSig.Signature.SequenceEqual(signature), "RRSIG round trip changed signature material.");
    Require(stream.Position == stream.Length, "RRSIG parser left unread bytes.");
});

if (args.Contains("--network-qualification"))
    ResolverPolicyQualification.RunNetwork(Check);
else
{
    Check("Concurrent verification using shared public key", () =>
    {
        Parallel.For(0, 4000, i =>
        {
            byte[] candidate = signature;
            if ((i & 1) != 0)
            {
                candidate = (byte[])signature.Clone();
                candidate[i % candidate.Length] ^= 1;
            }

            Require(verifier.IsSignatureValid(expectedInput, candidate, default) == ((i & 1) == 0), "Concurrent verification produced an incorrect result.");
        });
    });

    Check("Fixed-length malformed signatures", () =>
    {
        Random random = new(204);
        byte[] candidate = new byte[signature.Length];
        for (int i = 0; i < 2000; i++)
        {
            random.NextBytes(candidate);
            Require(!verifier.IsSignatureValid(expectedInput, candidate, default), "Malformed signature accepted.");
        }
    });

    ResolverPolicyQualification.RunMalformedKeys(Check);
    ResolverPolicyQualification.RunCryptographicParameters(Check);
    ResolverPolicyQualification.RunProvenance(Check);
    ResolverPolicyQualification.RunAnchorOrdering(Check);
    ResolverPolicyQualification.RunZoneMembership(Check);
    ResolverPolicyQualification.Run(Check);
}

Console.WriteLine($"ML-DSA qualification: {passed} passed, {failed} failed.");
return failed == 0 ? 0 : 1;
