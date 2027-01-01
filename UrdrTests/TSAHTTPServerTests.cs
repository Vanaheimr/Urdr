/*
 * Copyright (c) 2015-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Urdr <https://github.com/Vanaheimr/Urdr>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Urdr.Asn1;

#endregion

namespace org.GraphDefined.Vanaheimr.Urdr.Tests
{

    [TestFixture]
    public sealed class TSAHTTPServerTests
    {

        [Test]
        [CancelAfter(20000)]
        public async Task StandaloneServer_TimestampsAndVerifiesEndToEnd(CancellationToken CancellationToken)
        {
            using var cert = TestCertificate.CreateEcdsa();
            var tsa        = new TimeStampAuthority(cert.Info, cert.PrivateKey);

            await using var server = new TSAHTTPServer(
                tsa,
                IPAddress: IPv4Address.Localhost,
                TCPPort:   IPPort.Zero,
                AutoStart: true);

            using var client = new TSAClient(
                $"http://127.0.0.1:{server.TCPPort}/",
                cert.Certificate,
                DNSClient: null);

            var payload = "hermod-tsa-server-test"u8.ToArray();
            var sha256  = await client.GetTimestamp(payload, AlgorithmIdentifier.Sha256, CancellationToken: CancellationToken);
            var sha512  = await client.GetTimestamp(payload, AlgorithmIdentifier.Sha512, CancellationToken: CancellationToken);

            Assert.Multiple(() =>
            {
                Assert.That(sha256.TstInfo.MessageImprint.HashedMessage, Is.EqualTo(SHA256.HashData(payload)));
                Assert.That(sha512.TstInfo.MessageImprint.HashedMessage, Is.EqualTo(SHA512.HashData(payload)));
            });
        }

        [Test]
        [CancelAfter(20000)]
        public async Task StandaloneServer_GetReturnsInfoBanner(CancellationToken CancellationToken)
        {
            using var cert = TestCertificate.CreateEcdsa();
            var tsa        = new TimeStampAuthority(cert.Info, cert.PrivateKey);

            await using var server = new TSAHTTPServer(
                tsa,
                IPAddress: IPv4Address.Localhost,
                TCPPort:   IPPort.Zero,
                AutoStart: true);

            using var http = new HTTPClient(URL.Parse($"http://127.0.0.1:{server.TCPPort}/"));
            var response   = await http.GET(HTTPPath.Root, CancellationToken: CancellationToken);

            Assert.Multiple(() =>
            {
                Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.OK));
                Assert.That(response.HTTPBodyAsUTF8String, Does.Contain("application/timestamp-query"));
            });
        }

        [Test]
        [CancelAfter(20000)]
        public async Task StandaloneServer_RejectsWrongContentTypeWith415(CancellationToken CancellationToken)
        {
            using var cert = TestCertificate.CreateEcdsa();
            var tsa        = new TimeStampAuthority(cert.Info, cert.PrivateKey);

            await using var server = new TSAHTTPServer(
                tsa,
                IPAddress: IPv4Address.Localhost,
                TCPPort:   IPPort.Zero,
                AutoStart: true);

            using var http = new HTTPClient(URL.Parse($"http://127.0.0.1:{server.TCPPort}/"));
            var response   = await http.POST(
                                 HTTPPath.Root,
                                 "not a tsq".ToUTF8Bytes(),
                                 HTTPContentType.Text.PLAIN,
                                 CancellationToken: CancellationToken);

            Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.UnsupportedMediaType));
        }

        [Test]
        [CancelAfter(20000)]
        public async Task StandaloneServer_RejectsOversizedBodyWith413(CancellationToken CancellationToken)
        {
            using var cert = TestCertificate.CreateEcdsa();
            var tsa        = new TimeStampAuthority(cert.Info, cert.PrivateKey);

            await using var server = new TSAHTTPServer(
                tsa,
                IPAddress:       IPv4Address.Localhost,
                TCPPort:         IPPort.Zero,
                MaxRequestBytes: 256,
                AutoStart:       true);

            // Send headers declaring an oversized body directly over TCP so we inspect the
            // immediate HTTP/1.1 413 response that Hermod writes before closing the connection.
            using var tcp = new TcpClient(AddressFamily.InterNetwork);
            await tcp.ConnectAsync(System.Net.IPAddress.Loopback, server.TCPPort.ToInt32(), CancellationToken);
            await using var stream = tcp.GetStream();

            var headers = Encoding.ASCII.GetBytes(
                "POST / HTTP/1.1\r\n" +
                "Host: 127.0.0.1\r\n" +
                $"Content-Type: {TSAHTTPServer.MediaTypeQuery}\r\n" +
                "Content-Length: 1024\r\n" +
                "Connection: close\r\n\r\n");
            await stream.WriteAsync(headers, CancellationToken);

            var buf  = new Byte[4096];
            var read = await stream.ReadAsync(buf, CancellationToken);
            var head = Encoding.ASCII.GetString(buf, 0, read);

            Assert.That(head, Does.StartWith("HTTP/1.1 413"), head);
        }

        [Test]
        [CancelAfter(20000)]
        public async Task AttachToSharedHTTPServer_ServesCustomPathAndEnforcesMaxRequestBytes(CancellationToken CancellationToken)
        {
            using var cert = TestCertificate.CreateEcdsa();
            var tsa        = new TimeStampAuthority(cert.Info, cert.PrivateKey);

            await using var sharedServer = new HTTPServer(
                IPAddress:               IPv4Address.Localhost,
                TCPPort:                 IPPort.Zero,
                DisableMaintenanceTasks: true,
                DisableWardenTasks:      true,
                AutoStart:               true);

            TSAHTTPServer.Attach(
                sharedServer,
                tsa,
                Path:            HTTPPath.Parse("/tsa"),
                MaxRequestBytes: 512);

            using var client = new TSAClient(
                $"http://127.0.0.1:{sharedServer.TCPPort}/tsa",
                cert.Certificate,
                DNSClient: null);

            var result = await client.GetTimestamp("attached-tsa"u8.ToArray(), CancellationToken: CancellationToken);
            Assert.That(result.TstInfo.MessageImprint.HashedMessage, Is.EqualTo(SHA256.HashData("attached-tsa"u8)));

            using var http = new HTTPClient(URL.Parse($"http://127.0.0.1:{sharedServer.TCPPort}/tsa"));
            var oversized  = await http.POST(
                                 HTTPPath.Parse("/tsa"),
                                 new Byte[1024],
                                 TSAClient.TimeStampQuery,
                                 CancellationToken: CancellationToken);
            Assert.That(oversized.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.RequestEntityTooLarge));
        }

        [Test]
        [CancelAfter(20000)]
        public async Task RawRelay_ForwardsDerWithoutTrustAnchorsAndOriginVerifiesChain(CancellationToken CancellationToken)
        {
            using var chain = TestCertificateChain.Create();
            var tsa = new TimeStampAuthority(
                chain.LeafInfo,
                chain.LeafPrivateKey,
                certificateChain: [ chain.IntermediateInfo ]);

            await using var server = new TSAHTTPServer(
                tsa,
                IPAddress: IPv4Address.Localhost,
                TCPPort:   IPPort.Zero,
                AutoStart: true);

            // Relay client has NO TSA trust anchors (e.g. a CSMS relaying for a charging station).
            using var relayClient = new TSAClient(
                $"http://127.0.0.1:{server.TCPPort}/",
                DNSClient: null);

            var stationRequest = TimeStampRequest.ForData("charging-session-start"u8, certReq: true);
            var rawReply       = await relayClient.SendRaw(stationRequest.Encode(), CancellationToken: CancellationToken);

            // Originating station verifies the raw DER reply end-to-end against its own trusted root.
            var decodedResponse = TimeStampResponse.Decode(rawReply);
            var roots           = new X509Certificate2Collection { chain.RootCertificate };
            var tstInfo         = decodedResponse.Verify(roots);

            Assert.Multiple(() =>
            {
                Assert.That(tstInfo.MessageImprint.HashedMessage, Is.EqualTo(stationRequest.MessageImprint.HashedMessage));
                Assert.That(tstInfo.Nonce,                        Is.EqualTo(stationRequest.Nonce));
            });

            // Calling SendAndVerify on a relay-only client must fail clearly.
            await Assert.ThatAsync(
                async () => await relayClient.SendAndVerify(stationRequest, CancellationToken),
                Throws.InvalidOperationException);

            // Enforcing MaxResponseBytes on SendRaw rejects oversized replies.
            await Assert.ThatAsync(
                async () => await relayClient.SendRaw(stationRequest.Encode(), MaxResponseBytes: 64, CancellationToken: CancellationToken),
                Throws.InstanceOf<InvalidDataException>());
        }

    }

}
