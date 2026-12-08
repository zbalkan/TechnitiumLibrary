using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Crypto.Parameters;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace TechnitiumLibrary.UnitTests.Dns.Dnssec
{
    [TestClass]
    public class TcpReuseInvestigationTests
    {
        private const string Zone = "transport.example.com";
        private const string Host = "www." + Zone;
        private const uint Ttl = 3600;

        // Test the raw TCP connection without resolver authentication, public
        // servers, or ML-DSA. The server independently prefixes DNS messages.
        [TestMethod]
        [DataRow(false, 0, 1, false)]
        [DataRow(false, 0, 128, false)]
        [DataRow(true, 1, 1, false)]
        [DataRow(true, 1, 128, false)]
        [DataRow(true, 300, 128, false)]
        [DataRow(true, 300, 128, true)]
        public async Task FreshAndSequentialTcpRetrieval(bool reuse, int addressCount, int keyCount, bool multipleWrites)
        {
            DnsResourceRecord[] keys = Enumerable.Range(0, keyCount).Select(i =>
            {
                var privateKey = new Ed25519PrivateKeyParameters(SHA256.HashData(
                    Encoding.ASCII.GetBytes("tcp-reuse:" + i)), 0);
                return new DnsResourceRecord(Zone, DnsResourceRecordType.DNSKEY, DnsClass.IN, Ttl,
                    new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ED25519,
                        DnssecPublicKey.Parse(DnssecAlgorithm.ED25519, privateKey.GeneratePublicKey().GetEncoded())));
            }).ToArray();
            DnsResourceRecord[] addresses = Enumerable.Range(0, addressCount).Select(i =>
                new DnsResourceRecord(Host, DnsResourceRecordType.A, DnsClass.IN, Ttl,
                    new DnsARecordData(new IPAddress(new byte[] { 192, 0, (byte)(i / 256), (byte)(i % 256) }))))
                .ToArray();

            using TcpListener server = new(IPAddress.Loopback, 0);
            server.Start();
            using CancellationTokenSource deadline = new(TimeSpan.FromSeconds(15));
            using TcpClientConnection connection = new(new NameServerAddress(server.LocalEndpoint, DnsTransportProtocol.Tcp), null);
            List<DnsResourceRecordType> observed = new();
            List<int> frameLengths = new();

            async Task Serve()
            {
                // Both requests must arrive on this one accepted socket.
                using TcpClient peer = await server.AcceptTcpClientAsync(deadline.Token);
                using NetworkStream stream = peer.GetStream();
                int count = reuse ? 2 : 1;
                byte[] prefix = new byte[2];
                for (int i = 0; i < count; i++)
                {
                    await stream.ReadExactlyAsync(prefix, deadline.Token);
                    int length = BinaryPrimitives.ReadUInt16BigEndian(prefix);
                    Assert.IsTrue(length >= 12, "Invalid DNS request frame length.");
                    byte[] message = new byte[length];
                    await stream.ReadExactlyAsync(message, deadline.Token);
                    using MemoryStream input = new(message);
                    DnsDatagram request = DnsDatagram.ReadFrom(input);
                    Assert.IsNull(request.ParsingException);
                    DnsQuestionRecord question = request.Question.Single();
                    Assert.AreEqual(DnsClass.IN, question.Class);
                    observed.Add(question.Type);
                    DnsResourceRecord[] records = question.Type switch
                    {
                        DnsResourceRecordType.A when question.Name == Host => addresses,
                        DnsResourceRecordType.DNSKEY when question.Name == Zone => keys,
                        _ => throw new InvalidOperationException("Unexpected question: " + question)
                    };
                    DnsDatagram response = new(request.Identifier, true, DnsOpcode.StandardQuery,
                        true, false, request.RecursionDesired, false, false, request.CheckingDisabled,
                        DnsResponseCode.NoError, request.Question, records,
                        udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
                    using MemoryStream output = new();
                    response.WriteTo(output);
                    byte[] payload = output.ToArray();
                    frameLengths.Add(payload.Length);
                    BinaryPrimitives.WriteUInt16BigEndian(prefix, checked((ushort)payload.Length));
                    if (multipleWrites)
                    {
                        // Separate prefix writes and several payload writes;
                        // TCP may coalesce them, so no segment-boundary assertion.
                        await stream.WriteAsync(prefix.AsMemory(0, 1), deadline.Token);
                        await stream.WriteAsync(prefix.AsMemory(1, 1), deadline.Token);
                        for (int offset = 0; offset < payload.Length; offset += 257)
                            await stream.WriteAsync(payload.AsMemory(offset, Math.Min(257, payload.Length - offset)), deadline.Token);
                    }
                    else
                    {
                        await stream.WriteAsync(prefix, deadline.Token);
                        await stream.WriteAsync(payload, deadline.Token);
                    }
                }

                // Keep the connection open until the client has validated
                // the final response, independently of server EOF handling.
                await Task.Delay(Timeout.Infinite, deadline.Token);
            }

            Task serving = Serve();
            async Task Query(string name, DnsResourceRecordType type, DnsResourceRecord[] expected, ushort id)
            {
                DnsDatagram request = new(id, false, DnsOpcode.StandardQuery, false, false,
                    true, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord(name, type, DnsClass.IN)],
                    udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
                DnsDatagram response = await connection.QueryAsync(request, 3000, 1, deadline.Token);
                Assert.IsNull(response.ParsingException);
                Assert.AreEqual(request.Identifier, response.Identifier);
                Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);
                Assert.IsFalse(response.Truncation);
                Assert.AreEqual(expected.Length, response.Answer.Count);
                for (int i = 0; i < expected.Length; i++)
                {
                    Assert.AreEqual(expected[i].Name, response.Answer[i].Name);
                    Assert.AreEqual(expected[i].Type, response.Answer[i].Type);
                    Assert.AreEqual(expected[i].Class, response.Answer[i].Class);
                    Assert.AreEqual(expected[i].RDATA, response.Answer[i].RDATA);
                }
            }

            try
            {
                if (reuse)
                    await Query(Host, DnsResourceRecordType.A, addresses, 1);
                await Query(Zone, DnsResourceRecordType.DNSKEY, keys, 2);
            }
            finally
            {
                await deadline.CancelAsync();
                try
                {
                    await serving;
                }
                catch (OperationCanceledException) when (deadline.IsCancellationRequested)
                {
                }
            }

            CollectionAssert.AreEqual(reuse
                ? new[] { DnsResourceRecordType.A, DnsResourceRecordType.DNSKEY }
                : new[] { DnsResourceRecordType.DNSKEY }, observed.ToArray());
            if (keyCount == 128)
                Assert.IsTrue(frameLengths.Last() > 4096, "Large DNSKEY fixture must exceed the initial receive buffer.");
            if (addressCount == 300)
                Assert.IsTrue(frameLengths[0] > 4096, "Large A fixture must exceed the initial receive buffer.");
        }
    }
}
