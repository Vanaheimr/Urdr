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

using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Urdr.Asn1;

#endregion

namespace org.GraphDefined.Vanaheimr.Urdr.Tests
{

    [TestFixture]
    public sealed class TimeStampAuthorityTests
    {

        [Test]
        public void Process_Rejects_UnsupportedHashLength()
        {

            using var cert = TestCertificate.CreateRsa();

            var tsa       = new TimeStampAuthority(
                                cert.Info,
                                cert.PrivateKey
                            );

            var request   = new TimeStampRequest(
                                new MessageImprint(
                                    AlgorithmIdentifier.Sha256,
                                    [1, 2, 3] // Should be 32 bytes for SHA-256, but is only 3 bytes here!
                                ),
                                certReq: true
                            );

            var response  = TimeStampResponse.Decode(
                                tsa.Process(
                                    request.Encode()
                                )
                            );

            Assert.Multiple(() => {
                Assert.That(response.Status.Status,      Is.EqualTo(PKI_Status.Rejection));
                Assert.That(response.Status.FailureInfo, Is.EqualTo(PKI_FailureInfo.BadAlg));
                Assert.That(response.TimeStampToken,     Is.Null);
            });

        }

        [Test]
        public void Process_Rejects_RequestWithUnknownExtension()
        {
            using var cert = TestCertificate.CreateRsa();
            var tsa = new TimeStampAuthority(cert.Info, cert.PrivateKey);
            var request = new TimeStampRequest(
                TimeStampRequest.ForData([1, 2, 3]).MessageImprint,
                nonce: new BigInteger(123456789),
                certReq: true,
                extensions:
                [
                    new TSP_Extension("1.2.3.4.5.999", IsCritical: false, Value: [0x05, 0x00])
                ]);

            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));

            Assert.Multiple(() => {
                Assert.That(response.Status.Status, Is.EqualTo(PKI_Status.Rejection));
                Assert.That(response.Status.FailureInfo, Is.EqualTo(PKI_FailureInfo.UnacceptedExtension));
                Assert.That(response.TimeStampToken, Is.Null);
            });

        }

        [Test]
        public void Process_WithoutRequestedPolicy_UsesDefaultPolicy()
        {

            using var cert  = TestCertificate.CreateRsa();

            var tsa         = new TimeStampAuthority(
                                  cert.Info,
                                  cert.PrivateKey,
                                  policyOid:           "1.3.6.1.4.1.99999.1.10",
                                  acceptedPolicyOids:  [
                                                           "1.3.6.1.4.1.99999.1.10",
                                                           "1.3.6.1.4.1.99999.1.11"
                                                       ]
                              );

            var request     = TimeStampRequest. ForData([1, 2, 3], certReq: true);
            var response    = TimeStampResponse.Decode (tsa.Process(request.Encode()));
            var tstInfo     = response.Verify(cert.Certificate);

            Assert.That(
                tstInfo.Policy,
                Is.EqualTo("1.3.6.1.4.1.99999.1.10")
            );

        }

        [Test]
        public void Process_WithAcceptedRequestedPolicy_UsesRequestedPolicy()
        {
            using var cert = TestCertificate.CreateRsa();
            var requestedPolicy = "1.3.6.1.4.1.99999.1.11";
            var tsa = new TimeStampAuthority(
                cert.Info,
                cert.PrivateKey,
                policyOid: "1.3.6.1.4.1.99999.1.10",
                acceptedPolicyOids:
                [
                    "1.3.6.1.4.1.99999.1.10",
                    requestedPolicy
                ]);

            var request = TimeStampRequest.ForData([1, 2, 3], certReq: true, policy: requestedPolicy);
            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));
            var tstInfo = response.Verify(cert.Certificate);

            Assert.Multiple(() =>
            {
                Assert.That(response.Status.Status, Is.EqualTo(PKI_Status.Granted));
                Assert.That(tstInfo.Policy, Is.EqualTo(requestedPolicy));
            });
        }

        [Test]
        public void Process_WithUnknownRequestedPolicy_RejectsRequest()
        {
            using var cert = TestCertificate.CreateRsa();
            var tsa = new TimeStampAuthority(
                cert.Info,
                cert.PrivateKey,
                policyOid: "1.3.6.1.4.1.99999.1.10",
                acceptedPolicyOids:
                [
                    "1.3.6.1.4.1.99999.1.10",
                    "1.3.6.1.4.1.99999.1.11"
                ]);

            var request = TimeStampRequest.ForData(
                [1, 2, 3],
                certReq: true,
                policy: "1.3.6.1.4.1.99999.1.99");
            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));

            Assert.Multiple(() =>
            {
                Assert.That(response.Status.Status, Is.EqualTo(PKI_Status.Rejection));
                Assert.That(response.Status.FailureInfo, Is.EqualTo(PKI_FailureInfo.UnacceptedPolicy));
                Assert.That(response.TimeStampToken, Is.Null);
            });
        }

        [Test]
        public void Process_DefaultPolicyIsAlwaysAccepted()
        {
            using var cert = TestCertificate.CreateRsa();
            var defaultPolicy = "1.3.6.1.4.1.99999.1.10";
            var tsa = new TimeStampAuthority(
                cert.Info,
                cert.PrivateKey,
                policyOid: defaultPolicy,
                acceptedPolicyOids: []);

            var request = TimeStampRequest.ForData([1, 2, 3], certReq: true, policy: defaultPolicy);
            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));
            var tstInfo = response.Verify(cert.Certificate);

            Assert.That(tstInfo.Policy, Is.EqualTo(defaultPolicy));
        }

        [Test]
        public void Process_WithRsaCertificate_TimestampsByteBlobAndVerifiesEndToEnd()
        {
            using var cert = TestCertificate.CreateRsa();
            var payload = Enumerable.Range(0, 4096)
                .Select(i => (byte)((i * 31 + 7) & 0xFF))
                .ToArray();

            AssertTimestampEndToEnd(cert, payload);
        }

        [Test]
        public void Process_WithEcdsaCertificate_TimestampsByteBlobAndVerifiesEndToEnd()
        {
            using var cert = TestCertificate.CreateEcdsa();
            var payload = Enumerable.Range(0, 4096)
                .Select(i => (byte)((i * 17 + 19) & 0xFF))
                .ToArray();

            AssertTimestampEndToEnd(cert, payload);
        }

        [Test]
        public void Process_WithEcdsaCertificate_ProducesCmsTokenAcceptedBySignedCms()
        {
            using var cert = TestCertificate.CreateEcdsa();
            var tsa = new TimeStampAuthority(cert.Info, cert.PrivateKey);
            var request = TimeStampRequest.ForData([1, 2, 3], certReq: true);
            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));

            var signedCms = new SignedCms();
            signedCms.Decode(response.TimeStampToken!);

            Assert.That(
                () => signedCms.CheckSignature(
                    [ cert.Certificate ],
                    verifySignatureOnly: true),
                Throws.Nothing);
        }

        [Test]
        public void Process_IncludesTsaDirectoryNameByDefault()
        {
            using var cert = TestCertificate.CreateRsa();
            var tsa = new TimeStampAuthority(cert.Info, cert.PrivateKey);
            var request = TimeStampRequest.ForData([1, 2, 3], certReq: true);

            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));
            var tstInfo = response.Verify(cert.Certificate);

            Assert.That(tstInfo.TsaGeneralName, Is.Not.Null.And.Not.Empty);

            var generalName = new Asn1Reader(tstInfo.TsaGeneralName!);
            var directoryName = generalName.ReadExplicit(4);
            _ = directoryName.ReadSequence();

            Assert.That(generalName.HasMore, Is.False);
        }

        [Test]
        public void Process_CanOmitTsaDirectoryName()
        {
            using var cert = TestCertificate.CreateRsa();
            var tsa = new TimeStampAuthority(cert.Info, cert.PrivateKey, tsaNameMode: TSA_NameMode.None);
            var request = TimeStampRequest.ForData([1, 2, 3], certReq: true);

            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));
            var tstInfo = response.Verify(cert.Certificate);

            Assert.That(tstInfo.TsaGeneralName, Is.Null);
        }

        [Test]
        public void Process_UsesDefaultAccuracy()
        {
            using var cert = TestCertificate.CreateRsa();
            var tsa = new TimeStampAuthority(cert.Info, cert.PrivateKey);
            var request = TimeStampRequest.ForData([1, 2, 3], certReq: true);

            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));
            var tstInfo = response.Verify(cert.Certificate);

            Assert.Multiple(() =>
            {
                Assert.That(tstInfo.Accuracy, Is.Not.Null);
                Assert.That(tstInfo.Accuracy!.Seconds, Is.EqualTo(1));
                Assert.That(tstInfo.Accuracy.Milliseconds, Is.Null);
                Assert.That(tstInfo.Accuracy.Microseconds, Is.Null);
            });
        }

        [Test]
        public void Process_CanUseCustomAccuracy()
        {
            using var cert = TestCertificate.CreateRsa();
            var tsa = new TimeStampAuthority(
                cert.Info,
                cert.PrivateKey,
                accuracy: new Accuracy(Seconds: 2, Milliseconds: 500, Microseconds: 250));
            var request = TimeStampRequest.ForData([1, 2, 3], certReq: true);

            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));
            var tstInfo = response.Verify(cert.Certificate);

            Assert.Multiple(() =>
            {
                Assert.That(tstInfo.Accuracy, Is.Not.Null);
                Assert.That(tstInfo.Accuracy!.Seconds, Is.EqualTo(2));
                Assert.That(tstInfo.Accuracy.Milliseconds, Is.EqualTo(500));
                Assert.That(tstInfo.Accuracy.Microseconds, Is.EqualTo(250));
            });
        }

        [Test]
        public void Process_CanOmitAccuracy()
        {
            using var cert = TestCertificate.CreateRsa();
            var tsa = new TimeStampAuthority(cert.Info, cert.PrivateKey, includeAccuracy: false);
            var request = TimeStampRequest.ForData([1, 2, 3], certReq: true);

            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));
            var tstInfo = response.Verify(cert.Certificate);

            Assert.That(tstInfo.Accuracy, Is.Null);
        }

        [Test]
        public void Process_DoesNotSetOrderingByDefault()
        {
            using var cert = TestCertificate.CreateRsa();
            var tsa = new TimeStampAuthority(cert.Info, cert.PrivateKey);
            var request = TimeStampRequest.ForData([1, 2, 3], certReq: true);

            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));
            var tstInfo = response.Verify(cert.Certificate);

            Assert.That(tstInfo.Ordering, Is.False);
        }

        [Test]
        public void Process_WithOrdering_SetsOrderingAndUsesStrictlyIncreasingGenTime()
        {
            using var cert = TestCertificate.CreateRsa();
            var tsa = new TimeStampAuthority(cert.Info, cert.PrivateKey, ordering: true);

            var first = Timestamp(tsa, cert, [1, 2, 3]);
            var second = Timestamp(tsa, cert, [4, 5, 6]);
            var third = Timestamp(tsa, cert, [7, 8, 9]);

            Assert.Multiple(() =>
            {
                Assert.That(first.Ordering, Is.True);
                Assert.That(second.Ordering, Is.True);
                Assert.That(third.Ordering, Is.True);
                Assert.That(second.GenTime, Is.GreaterThan(first.GenTime));
                Assert.That(third.GenTime, Is.GreaterThan(second.GenTime));
            });
        }

        [Test]
        public void Process_UsesInjectedTimeProvider()
        {
            using var cert = TestCertificate.CreateEcdsa();
            var fixedTime = new DateTimeOffset(DateTime.UtcNow.Year, DateTime.UtcNow.Month, DateTime.UtcNow.Day,
                                               DateTime.UtcNow.Hour, DateTime.UtcNow.Minute, DateTime.UtcNow.Second,
                                               TimeSpan.Zero);
            var clock = new FakeTimeProvider(fixedTime);

            var tsa = new TimeStampAuthority(
                cert.Info,
                cert.PrivateKey,
                timeProvider: clock);

            var request  = TimeStampRequest.ForData([10, 20, 30], certReq: true);
            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));
            var tstInfo  = response.Verify(cert.Certificate);

            Assert.That(tstInfo.GenTime, Is.EqualTo(fixedTime.UtcDateTime));
        }

        [Test]
        public void Process_WithOrderingAndFrozenTimeProvider_ProducesStrictlyIncreasingGenTime()
        {
            using var cert = TestCertificate.CreateEcdsa();
            var fixedTime  = new DateTimeOffset(DateTime.UtcNow, TimeSpan.Zero);
            var clock      = new FakeTimeProvider(fixedTime);

            var tsa = new TimeStampAuthority(
                cert.Info,
                cert.PrivateKey,
                ordering:     true,
                timeProvider: clock);

            var first  = Timestamp(tsa, cert, [1]);
            var second = Timestamp(tsa, cert, [2]);
            var third  = Timestamp(tsa, cert, [3]);

            Assert.Multiple(() =>
            {
                Assert.That(first.GenTime,  Is.EqualTo(fixedTime.UtcDateTime));
                Assert.That(second.GenTime, Is.EqualTo(first.GenTime.AddTicks(1)));
                Assert.That(third.GenTime,  Is.EqualTo(second.GenTime.AddTicks(1)));
            });
        }

        [Test]
        public void Process_WhenTimeNotAvailable_RejectsWithTimeNotAvailable()
        {
            using var cert = TestCertificate.CreateEcdsa();
            var synced     = false;

            var tsa = new TimeStampAuthority(
                cert.Info,
                cert.PrivateKey,
                isTimeAvailable: () => synced);

            var request = TimeStampRequest.ForData([1, 2, 3], certReq: true);
            var rejected = TimeStampResponse.Decode(tsa.Process(request.Encode()));

            Assert.Multiple(() =>
            {
                Assert.That(rejected.Status.Status,      Is.EqualTo(PKI_Status.Rejection));
                Assert.That(rejected.Status.FailureInfo, Is.EqualTo(PKI_FailureInfo.TimeNotAvailable));
                Assert.That(rejected.TimeStampToken,     Is.Null);
            });

            synced = true;
            var granted = TimeStampResponse.Decode(tsa.Process(request.Encode()));
            var tstInfo = granted.Verify(cert.Certificate);

            Assert.Multiple(() =>
            {
                Assert.That(granted.Status.Status, Is.EqualTo(PKI_Status.Granted));
                Assert.That(tstInfo.MessageImprint.HashedMessage, Is.EqualTo(request.MessageImprint.HashedMessage));
            });
        }

        [Test]
        public void Process_UsesDynamicAccuracyProvider()
        {
            using var cert = TestCertificate.CreateEcdsa();
            var currentAccuracy = new Accuracy(Milliseconds: 250);

            var tsa = new TimeStampAuthority(
                cert.Info,
                cert.PrivateKey,
                accuracyProvider: () => currentAccuracy);

            var first = Timestamp(tsa, cert, [1, 2]);
            currentAccuracy = new Accuracy(Seconds: 3, Milliseconds: 100);
            var second = Timestamp(tsa, cert, [3, 4]);

            Assert.Multiple(() =>
            {
                Assert.That(first.Accuracy?.Milliseconds,  Is.EqualTo(250));
                Assert.That(second.Accuracy?.Seconds,      Is.EqualTo(3));
                Assert.That(second.Accuracy?.Milliseconds, Is.EqualTo(100));
            });
        }

        [Test]
        public void Process_AcceptsSha256Sha384AndSha512Simultaneously()
        {
            using var cert = TestCertificate.CreateEcdsa();
            var tsa        = new TimeStampAuthority(cert.Info, cert.PrivateKey, digestAlgorithm: AlgorithmIdentifier.Sha256);
            var payload    = "multi-hash-payload"u8.ToArray();

            foreach (var (alg, expectedHash) in new[]
            {
                (AlgorithmIdentifier.Sha256, SHA256.HashData(payload)),
                (AlgorithmIdentifier.Sha384, SHA384.HashData(payload)),
                (AlgorithmIdentifier.Sha512, SHA512.HashData(payload)),
            })
            {
                var req  = TimeStampRequest.ForData(payload, alg, certReq: true);
                var resp = TimeStampResponse.Decode(tsa.Process(req.Encode()));
                var tst  = resp.Verify(cert.Certificate);

                Assert.Multiple(() =>
                {
                    Assert.That(resp.Status.Status, Is.EqualTo(PKI_Status.Granted));
                    Assert.That(tst.MessageImprint.HashAlgorithm.Algorithm, Is.EqualTo(alg.Algorithm));
                    Assert.That(tst.MessageImprint.HashedMessage, Is.EqualTo(expectedHash));
                });
            }
        }

        [Test]
        public void Process_WithRestrictedHashAlgorithms_RejectsDisallowedAlgorithm()
        {
            using var cert = TestCertificate.CreateEcdsa();
            var tsa        = new TimeStampAuthority(
                                 cert.Info,
                                 cert.PrivateKey,
                                 acceptedHashAlgorithmOids: [OIDMap.Sha256]);

            var sha256Req  = TimeStampRequest.ForData([1, 2, 3], AlgorithmIdentifier.Sha256, certReq: true);
            var sha384Req  = TimeStampRequest.ForData([1, 2, 3], AlgorithmIdentifier.Sha384, certReq: true);

            var sha256Resp = TimeStampResponse.Decode(tsa.Process(sha256Req.Encode()));
            var sha384Resp = TimeStampResponse.Decode(tsa.Process(sha384Req.Encode()));

            Assert.Multiple(() =>
            {
                Assert.That(sha256Resp.Status.Status,      Is.EqualTo(PKI_Status.Granted));
                Assert.That(sha384Resp.Status.Status,      Is.EqualTo(PKI_Status.Rejection));
                Assert.That(sha384Resp.Status.FailureInfo, Is.EqualTo(PKI_FailureInfo.BadAlg));
                Assert.That(sha384Resp.TimeStampToken,     Is.Null);
            });
        }

        [TestCase("-5")]
        [TestCase("-128")]
        [TestCase("0")]
        [TestCase("-170141183460469231731687303715884105729")]
        public void Process_EchoesAnyIntegerAsNonce(string nonceText)
        {
            using var cert = TestCertificate.CreateEcdsa();
            var tsa        = new TimeStampAuthority(cert.Info, cert.PrivateKey);
            var nonce      = BigInteger.Parse(nonceText);
            var request    = new TimeStampRequest(TimeStampRequest.ForData([1, 2, 3]).MessageImprint, nonce: nonce);

            var tstInfo    = TimeStampResponse.Decode(tsa.Process(request.Encode())).Verify(cert.Certificate);

            Assert.That(tstInfo.Nonce, Is.EqualTo(nonce));
        }

        [TestCase(0)]
        [TestCase(2)]
        public void Process_Rejects_UnsupportedVersion(int version)
        {
            using var cert = TestCertificate.CreateEcdsa();
            var tsa        = new TimeStampAuthority(cert.Info, cert.PrivateKey);
            var request    = new TimeStampRequest(TimeStampRequest.ForData([1, 2, 3]).MessageImprint, version: version);

            AssertRejected(tsa, request, PKI_FailureInfo.BadRequest);
        }

        [Test]
        public void Process_Rejects_WhileCertificateIsNotValid()
        {
            using var cert = TestCertificate.CreateEcdsa();
            var clock      = new FakeTimeProvider(DateTimeOffset.UtcNow);
            var tsa        = new TimeStampAuthority(cert.Info, cert.PrivateKey, timeProvider: clock);
            var request    = TimeStampRequest.ForData([1, 2, 3]);

            clock.SetUtcNow(new DateTimeOffset(cert.Certificate.NotBefore).AddSeconds(-1));
            AssertRejected(tsa, request, PKI_FailureInfo.SystemFailure);

            clock.SetUtcNow(new DateTimeOffset(cert.Certificate.NotAfter));
            Assert.That(TimeStampResponse.Decode(tsa.Process(request.Encode())).Status.Status, Is.EqualTo(PKI_Status.Granted));

            clock.SetUtcNow(new DateTimeOffset(cert.Certificate.NotAfter).AddSeconds(1));
            AssertRejected(tsa, request, PKI_FailureInfo.SystemFailure);
        }

        [Test]
        public void Constructor_Rejects_KeyOfAnotherCertificate()
        {
            using var ecdsa1 = TestCertificate.CreateEcdsa();
            using var ecdsa2 = TestCertificate.CreateEcdsa();
            using var rsa1   = TestCertificate.CreateRsa();
            using var rsa2   = TestCertificate.CreateRsa();

            Assert.Multiple(() =>
            {
                Assert.That(() => new TimeStampAuthority(ecdsa1.Info, ecdsa2.PrivateKey), Throws.ArgumentException);
                Assert.That(() => new TimeStampAuthority(rsa1.Info,   rsa2.PrivateKey),   Throws.ArgumentException);
                Assert.That(() => new TimeStampAuthority(ecdsa1.Info, rsa1.PrivateKey),   Throws.ArgumentException);
            });
        }

        [Test]
        public void Constructor_Rejects_CertificateNotReservedForTimeStamping()
        {
            using var noEku       = TestCertificateChain.Create(includeTimeStampEku: false);
            using var nonCritical = TestCertificateChain.Create(criticalEku: false);
            using var other       = TestCertificate.CreateEcdsa("1.3.6.1.5.5.7.3.2");
            using var additional  = TestCertificate.CreateEcdsa(OIDMap.EkuTimeStamping, "1.3.6.1.5.5.7.3.2");

            Assert.Multiple(() =>
            {
                Assert.That(() => new TimeStampAuthority(noEku.LeafInfo,       noEku.LeafPrivateKey),       Throws.ArgumentException);
                Assert.That(() => new TimeStampAuthority(nonCritical.LeafInfo, nonCritical.LeafPrivateKey), Throws.ArgumentException);
                Assert.That(() => new TimeStampAuthority(other.Info,           other.PrivateKey),           Throws.ArgumentException);
                Assert.That(() => new TimeStampAuthority(additional.Info,      additional.PrivateKey),      Throws.ArgumentException);
            });
        }

        [Test]
        public void Verify_Rejects_CertificateWithAdditionalKeyPurpose()
        {
            using var cert = TestCertificate.CreateEcdsa(OIDMap.EkuTimeStamping, "1.3.6.1.5.5.7.3.2");
            var response   = UncheckedTSA.Issue(TimeStampRequest.ForData([1, 2, 3]), cert.Info, cert.PrivateKey);

            Assert.That(response.TryVerify(cert.Certificate, out _, out var error), Is.False);
            Assert.That(error, Does.Contain("weiteren Verwendungszwecke"));
        }

        [Test]
        public void Process_AnswersEveryMutatedRequest()
        {
            using var cert = TestCertificate.CreateEcdsa();
            var tsa        = new TimeStampAuthority(cert.Info, cert.PrivateKey);
            var valid      = TimeStampRequest.ForData([1, 2, 3], policy: OIDMap.DefaultTsaPolicy).Encode();
            var random     = new Random(3161);

            for (var i = 0; i < 5000; i++)
            {
                var mutated = (byte[]) valid.Clone();
                for (var j = random.Next(1, 4); j > 0; j--)
                    mutated[random.Next(mutated.Length)] = (byte) random.Next(256);

                Assert.That(
                    () => TimeStampResponse.Decode(tsa.Process(mutated)),
                    Throws.Nothing,
                    Convert.ToHexString(mutated));
            }
        }

        private static void AssertRejected(TimeStampAuthority tsa, TimeStampRequest request, PKI_FailureInfo failureInfo)
        {
            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));

            Assert.Multiple(() =>
            {
                Assert.That(response.Status.Status,      Is.EqualTo(PKI_Status.Rejection));
                Assert.That(response.Status.FailureInfo, Is.EqualTo(failureInfo));
                Assert.That(response.TimeStampToken,     Is.Null);
            });
        }

        private static void AssertTimestampEndToEnd(TestCertificate cert, byte[] payload)
        {
            var tsa = new TimeStampAuthority(cert.Info, cert.PrivateKey);
            var request = TimeStampRequest.ForData(payload, certReq: true, policy: OIDMap.DefaultTsaPolicy);

            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));
            var extractedTstInfoDer = response.ExtractTstInfoDer();
            var extractedTstInfo = TSTInfo.Decode(extractedTstInfoDer);
            var verifiedTstInfo = response.Verify(cert.Certificate);

            var signedCms = new SignedCms();
            signedCms.Decode(response.TimeStampToken!);
            signedCms.CheckSignature(new X509Certificate2Collection { cert.Certificate }, verifySignatureOnly: true);

            var expectedHash = SHA256.HashData(payload);
            var tokenContainsSignerCertificate = signedCms.Certificates
                .Cast<X509Certificate2>()
                .Any(x => x.RawData.SequenceEqual(cert.Certificate.RawData));

            Assert.Multiple(() =>
            {
                Assert.That(response.Status.Status, Is.EqualTo(PKI_Status.Granted));
                Assert.That(response.TimeStampToken, Is.Not.Null.And.Not.Empty);
                Assert.That(signedCms.ContentInfo.ContentType.Value, Is.EqualTo(OIDMap.IdCtTstInfo));
                Assert.That(tokenContainsSignerCertificate, Is.True);

                Assert.That(request.MessageImprint.HashedMessage, Is.EqualTo(expectedHash));
                Assert.That(extractedTstInfo.MessageImprint.HashedMessage, Is.EqualTo(expectedHash));
                Assert.That(verifiedTstInfo.MessageImprint.HashedMessage, Is.EqualTo(expectedHash));
                Assert.That(verifiedTstInfo.MessageImprint.HashAlgorithm.Algorithm, Is.EqualTo(OIDMap.Sha256));
                Assert.That(verifiedTstInfo.Nonce, Is.EqualTo(request.Nonce));
                Assert.That(verifiedTstInfo.Policy, Is.EqualTo(OIDMap.DefaultTsaPolicy));
                Assert.That(verifiedTstInfo.TsaGeneralName, Is.Not.Null.And.Not.Empty);
                Assert.That(verifiedTstInfo.Ordering, Is.False);
                Assert.That(verifiedTstInfo.SerialNumber.Sign, Is.Positive);
                Assert.That(verifiedTstInfo.GenTime, Is.EqualTo(DateTime.UtcNow).Within(TimeSpan.FromSeconds(10)));
            });
        }

        private static TSTInfo Timestamp(TimeStampAuthority tsa, TestCertificate cert, byte[] payload)
        {
            var request = TimeStampRequest.ForData(payload, certReq: true);
            var response = TimeStampResponse.Decode(tsa.Process(request.Encode()));
            return response.Verify(cert.Certificate);
        }
    }

}
