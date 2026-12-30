/*
 * Copyright (c) 2015-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Urdr.Asn1;

#endregion

namespace org.GraphDefined.Vanaheimr.Urdr.Tests
{

    [TestFixture]
    public sealed class CertificateChainTests
    {

        [Test]
        public void Process_EmbedsIntermediateCertificate_AndVerifiesAgainstTrustedRoot()
        {
            using var chain = TestCertificateChain.Create();

            var tsa = new TimeStampAuthority(
                chain.LeafInfo,
                chain.LeafPrivateKey,
                certificateChain: [ chain.IntermediateInfo ]);

            var request  = TimeStampRequest.ForData("chain-verified-payload"u8, certReq: true);
            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));

            var signedCms = new SignedCms();
            signedCms.Decode(response.TimeStampToken!);

            var roots = new X509Certificate2Collection { chain.RootCertificate };
            var tstInfo = response.Verify(roots);

            Assert.Multiple(() =>
            {
                Assert.That(signedCms.Certificates.Count, Is.EqualTo(2));
                Assert.That(tstInfo.MessageImprint.HashedMessage, Is.EqualTo(SHA256.HashData("chain-verified-payload"u8)));
                Assert.That(tstInfo.Nonce, Is.EqualTo(request.Nonce));
            });
        }

        [Test]
        public void VerifyChain_RejectsUntrustedRoot()
        {
            using var chain     = TestCertificateChain.Create(rootCn: "Real Root CA");
            using var otherRoot = TestCertificateChain.Create(rootCn: "Untrusted Root CA");

            var tsa = new TimeStampAuthority(
                chain.LeafInfo,
                chain.LeafPrivateKey,
                certificateChain: [ chain.IntermediateInfo ]);

            var request  = TimeStampRequest.ForData([1, 2, 3], certReq: true);
            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));

            var wrongRoots = new X509Certificate2Collection { otherRoot.RootCertificate };

            var ok = response.TryVerify(wrongRoots, out var tstInfo, out var error);

            Assert.Multiple(() =>
            {
                Assert.That(ok,      Is.False);
                Assert.That(tstInfo, Is.Null);
                Assert.That(error,   Is.Not.Null.And.Not.Empty);
            });
        }

        [Test]
        public void VerifyChain_WithExtraCertificates_SucceedsWhenCertReqFalse()
        {
            using var chain = TestCertificateChain.Create();

            var tsa = new TimeStampAuthority(
                chain.LeafInfo,
                chain.LeafPrivateKey,
                certificateChain: [ chain.IntermediateInfo ]);

            var request  = TimeStampRequest.ForData([4, 5, 6], certReq: false);
            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));

            var roots = new X509Certificate2Collection { chain.RootCertificate };

            // Without extra certificates, the token has no embedded certs so verification must fail.
            Assert.That(response.TryVerify(roots, out _, out _), Is.False);

            // Passing leaf + intermediate via extraCertificates allows verification to succeed.
            var extra = new X509Certificate2Collection { chain.LeafCertificate, chain.IntermediateCertificate };
            var tstInfo = response.Verify(roots, extra);

            Assert.That(tstInfo.MessageImprint.HashedMessage, Is.EqualTo(SHA256.HashData([4, 5, 6])));
        }

        [Test]
        public void VerifyChain_RejectsExpiredLeafAtGenTime()
        {
            var now = DateTimeOffset.UtcNow;
            using var chain = TestCertificateChain.Create(
                notBefore: now.AddDays(-10),
                notAfter:  now.AddDays(-1));

            var request  = TimeStampRequest.ForData([7, 8, 9], certReq: true);
            var response = UncheckedTSA.Issue(request, chain.LeafInfo, chain.LeafPrivateKey, [ chain.IntermediateInfo ]);
            var roots    = new X509Certificate2Collection { chain.RootCertificate };

            Assert.That(response.TryVerify(roots, out _, out var error), Is.False);
            Assert.That(error, Does.Contain("gültig"));
        }

        [Test]
        public void VerifyChain_RejectsNonCriticalTimeStampingEku()
        {
            using var chain = TestCertificateChain.Create(criticalEku: false);

            var request  = TimeStampRequest.ForData([9, 8, 7], certReq: true);
            var response = UncheckedTSA.Issue(request, chain.LeafInfo, chain.LeafPrivateKey, [ chain.IntermediateInfo ]);
            var roots    = new X509Certificate2Collection { chain.RootCertificate };

            Assert.That(response.TryVerify(roots, out _, out var error), Is.False);
            Assert.That(error, Does.Contain("kritische"));
        }

        [Test]
        [CancelAfter(20000)]
        public async Task TSAClient_WithTrustedRootCollection_VerifiesFullChainOverHermodHTTPServer(CancellationToken CancellationToken)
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

            var roots = new X509Certificate2Collection { chain.RootCertificate };
            using var client = new TSAClient(
                $"http://127.0.0.1:{server.TCPPort}/",
                roots,
                DNSClient: null);

            var payload = "full-chain-http-payload"u8.ToArray();
            var result  = await client.GetTimestamp(payload, AlgorithmIdentifier.Sha384, CancellationToken: CancellationToken);

            Assert.Multiple(() =>
            {
                Assert.That(result.TstInfo.MessageImprint.HashAlgorithm.Algorithm, Is.EqualTo(OIDMap.Sha384));
                Assert.That(result.TstInfo.MessageImprint.HashedMessage, Is.EqualTo(SHA384.HashData(payload)));
                Assert.That(result.SignerCertificate.RawData, Is.EqualTo(chain.LeafCertificate.RawData));
            });
        }

    }

}
