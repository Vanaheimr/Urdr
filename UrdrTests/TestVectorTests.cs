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

using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Urdr.Asn1;

#endregion

namespace org.GraphDefined.Vanaheimr.Urdr.Tests
{

    /// <summary>
    /// Requests and responses which OpenSSL made and which never change: see TestVectors/README.md.
    /// A mistake Urdr makes when writing and when reading is not seen by its own round trip, but here.
    /// </summary>
    [TestFixture]
    public sealed class TestVectorTests
    {

        #region Data

        private static readonly String       Folder   = Path.Combine(Path.GetDirectoryName(typeof(TestVectorTests).Assembly.Location)!, "TestVectors");
        private static readonly VectorFile   Vectors  = JsonSerializer.Deserialize<VectorFile>(
                                                            File.ReadAllText(Path.Combine(Folder, "vectors.json")),
                                                            JsonSerializerOptions.Web
                                                        )!;

        public sealed record VectorFile(String Generator, String Message, RequestVector[] Requests, ResponseVector[] Responses);

        public sealed record RequestVector (String    File,
                                            String    Result,
                                            String    Answer,
                                            Int32     Version,
                                            String?   HashAlgorithm,
                                            String?   HashedMessage,
                                            String?   Policy,
                                            String?   Nonce,
                                            Boolean   CertReq,
                                            String    Comment);

        public sealed record ResponseVector(String    File,
                                            String    Result,
                                            String    Status,
                                            String?   Failure,
                                            String?   Certificate,
                                            String?   Root,
                                            String?   HashAlgorithm,
                                            String?   HashedMessage,
                                            String?   Policy,
                                            String?   SerialNumber,
                                            String?   GenTime,
                                            Int32[]?  Accuracy,
                                            Boolean   Ordering,
                                            String?   Nonce,
                                            String    Comment);

        private static IEnumerable<TestCaseData> ValidRequests      => Cases(Vectors.Requests. Where(vector => vector.Result == "valid"),   vector => vector.File);
        private static IEnumerable<TestCaseData> InvalidRequests    => Cases(Vectors.Requests. Where(vector => vector.Result == "invalid"), vector => vector.File);
        private static IEnumerable<TestCaseData> Tokens             => Cases(Vectors.Responses.Where(vector => vector.Result == "valid" && vector.Status == "granted"),   vector => vector.File);
        private static IEnumerable<TestCaseData> Rejections         => Cases(Vectors.Responses.Where(vector => vector.Result == "valid" && vector.Status == "rejection"), vector => vector.File);
        private static IEnumerable<TestCaseData> InvalidResponses   => Cases(Vectors.Responses.Where(vector => vector.Result == "invalid"), vector => vector.File);

        private static IEnumerable<TestCaseData> Cases<T>(IEnumerable<T> Vectors, Func<T, String> Name)
            => Vectors.Select(vector => new TestCaseData(vector).SetArgDisplayNames(Name(vector)));

        #endregion


        [Test]
        public void EveryFileIsAVectorAndEveryVectorHasAFile()
        {

            var listed  = Vectors.Requests.Select(vector => vector.File).Concat(Vectors.Responses.Select(vector => vector.File)).ToArray();
            var files   = Directory.EnumerateFiles(Folder).
                                    Select(Path.GetFileName).
                                    Where (name => name!.EndsWith(".tsq") || name.EndsWith(".tsr"));

            Assert.That(listed, Is.Unique);
            Assert.That(files,  Is.EquivalentTo(listed));

            // A misspelled result or status would silently belong to none of the tests below.
            Assert.That(ValidRequests.Count() + InvalidRequests.Count() + Tokens.Count() + Rejections.Count() + InvalidResponses.Count(),
                        Is.EqualTo(listed.Length));

        }

        [TestCaseSource(nameof(ValidRequests))]
        public void ARequestIsReadAndWrittenAsOpenSSLHasIt(RequestVector Vector)
        {

            var der      = Read(Vector.File);
            var request  = TimeStampRequest.Decode(der);

            Assert.Multiple(() => {
                Assert.That(request.Version,                                 Is.EqualTo(Vector.Version));
                Assert.That(request.MessageImprint.HashAlgorithm.Algorithm,  Is.EqualTo(OIDOf(Vector.HashAlgorithm)));
                Assert.That(Hex(request.MessageImprint.HashedMessage),       Is.EqualTo(Vector.HashedMessage));
                Assert.That(request.ReqPolicy,                               Is.EqualTo(Vector.Policy));
                Assert.That(request.Nonce,                                   Is.EqualTo(Integer(Vector.Nonce)));
                Assert.That(request.CertReq,                                 Is.EqualTo(Vector.CertReq));
                Assert.That(Hex(request.Encode()),                           Is.EqualTo(Hex(der)));
            });

        }

        [TestCaseSource(nameof(InvalidRequests))]
        public void AnInvalidRequestIsNotRead(RequestVector Vector)
        {
            Assert.That(() => TimeStampRequest.Decode(Read(Vector.File)),
                        Throws.InstanceOf<InvalidDataException>().Or.InstanceOf<EndOfStreamException>(),
                        Vector.Comment);
        }

        [TestCaseSource(nameof(ValidRequests))]
        [TestCaseSource(nameof(InvalidRequests))]
        public void TheAuthorityGivesTheExpectedAnswer(RequestVector Vector)
        {

            using var certificate  = TestCertificate.CreateEcdsa();
            var       response     = TimeStampResponse.Decode(
                                         new TimeStampAuthority(certificate.Info, certificate.PrivateKey).
                                             Process(Read(Vector.File))
                                     );

            if (Vector.Answer == "granted")
            {
                var tstInfo = response.Verify(certificate.Certificate);
                Assert.Multiple(() => {
                    Assert.That(Hex(tstInfo.MessageImprint.HashedMessage),  Is.EqualTo(Vector.HashedMessage));
                    Assert.That(tstInfo.Nonce,                              Is.EqualTo(Integer(Vector.Nonce)));
                });
            }
            else
                Assert.Multiple(() => {
                    Assert.That(response.Status.Status,       Is.EqualTo(PKI_Status.Rejection), Vector.Comment);
                    Assert.That(response.Status.FailureInfo,  Is.EqualTo(Enum.Parse<PKI_FailureInfo>(Vector.Answer, ignoreCase: true)), Vector.Comment);
                    Assert.That(response.TimeStampToken,      Is.Null);
                });

        }

        [TestCaseSource(nameof(Tokens))]
        public void ATokenOfOpenSSLIsVerified(ResponseVector Vector)
        {

            var       der          = Read(Vector.File);
            var       response     = TimeStampResponse.Decode(der);
            using var certificate  = Certificate(Vector.Certificate!);
            var       tstInfo      = response.Verify(certificate);

            Assert.Multiple(() => {

                Assert.That(tstInfo.Version,                                 Is.EqualTo(1));
                Assert.That(tstInfo.MessageImprint.HashAlgorithm.Algorithm,  Is.EqualTo(OIDOf(Vector.HashAlgorithm)));
                Assert.That(Hex(tstInfo.MessageImprint.HashedMessage),       Is.EqualTo(Vector.HashedMessage));
                Assert.That(tstInfo.Policy,                                  Is.EqualTo(Vector.Policy));
                Assert.That(tstInfo.SerialNumber,                            Is.EqualTo(Integer(Vector.SerialNumber)));
                Assert.That(tstInfo.GenTime,                                 Is.EqualTo(DateTime.Parse(Vector.GenTime!, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)));
                Assert.That(tstInfo.Ordering,                                Is.EqualTo(Vector.Ordering));
                Assert.That(tstInfo.Nonce,                                   Is.EqualTo(Integer(Vector.Nonce)));

                Assert.That(tstInfo.Accuracy is Accuracy accuracy
                                ? new[] { accuracy.Seconds ?? 0, accuracy.Milliseconds ?? 0, accuracy.Microseconds ?? 0 }
                                : null,                                      Is.EqualTo(Vector.Accuracy));

                Assert.That(Hex(tstInfo. Encode()),                          Is.EqualTo(Hex(response.ExtractTstInfoDer())));
                Assert.That(Hex(response.Encode()),                          Is.EqualTo(Hex(der)));

            });

            if (Vector.Root is not null)
            {
                using var root = Certificate(Vector.Root);
                Assert.That(response.Verify(new X509Certificate2Collection(root)).SerialNumber,  Is.EqualTo(tstInfo.SerialNumber));
            }

        }

        [TestCaseSource(nameof(Rejections))]
        public void ARejectionOfOpenSSLIsRead(ResponseVector Vector)
        {

            var response = TimeStampResponse.Decode(Read(Vector.File));

            Assert.Multiple(() => {
                Assert.That(response.Status.Status,       Is.EqualTo(PKI_Status.Rejection));
                Assert.That(response.Status.FailureInfo,  Is.EqualTo(Enum.Parse<PKI_FailureInfo>(Vector.Failure!, ignoreCase: true)));
                Assert.That(response.TimeStampToken,      Is.Null);
            });

        }

        /// <summary>
        /// What the message of the refusal says, so that no vector is refused for another reason than its own.
        /// Where .NET checks the signature, the message is not ours: there it is the type of the exception.
        /// </summary>
        private static readonly Dictionary<String, String?> Reasons = new() {
            ["response-changed-hash.tsr"]             = null,
            ["response-changed-signature.tsr"]        = null,
            ["response-other-certificate.tsr"]        = "nicht vom erwarteten TSA-Zertifikat",
            ["response-certificate-twin.tsr"]         = "certHash",
            ["response-no-signing-certificate.tsr"]   = "kein signingCertificateV2-Attribut",
            ["response-wrong-content-type.tsr"]       = "ContentType",
            ["response-two-signers.tsr"]              = "SignerInfo",
            ["response-eku-not-critical.tsr"]         = "muss eine kritische Extended-Key-Usage",
            ["response-eku-not-alone.tsr"]            = "keine weiteren Verwendungszwecke",
            ["response-eku-missing.tsr"]              = "keine Extended-Key-Usage",
            ["response-trailing-field.tsr"]           = "Trailing data after the TimeStampToken",
            ["response-trailing-data.tsr"]            = "Trailing data after TimeStampResp",
            ["response-before-certificate.tsr"]       = "GenTime-Zeitpunkt nicht gültig",
            ["response-version-2.tsr"]                = "version 2",
            ["response-nonce-twice.tsr"]              = "misplaced tag 0x02 in TSTInfo",
            ["response-accuracy-after-ordering.tsr"]  = "misplaced tag 0x30 in TSTInfo",
            ["response-gentime-local.tsr"]            = "not in UTC"
        };

        [TestCaseSource(nameof(InvalidResponses))]
        public void AnInvalidResponseIsNotVerified(ResponseVector Vector)
        {

            using var certificate  = Certificate(Vector.Certificate!);

            Assert.That(() => TimeStampResponse.Decode(Read(Vector.File)).Verify(certificate),
                        Reasons[Vector.File] is String reason
                            ? Throws.InstanceOf<InvalidDataException>().With.Message.Contains(reason)
                            : Throws.InstanceOf<CryptographicException>(),
                        Vector.Comment);

        }


        #region Helpers

        private static Byte[] Read(String FileName)
            => File.ReadAllBytes(Path.Combine(Folder, FileName));

        private static X509Certificate2 Certificate(String FileName)
            => X509CertificateLoader.LoadCertificateFromFile(Path.Combine(Folder, FileName));

        private static String Hex(Byte[] Bytes)
            => Convert.ToHexStringLower(Bytes);

        private static String? OIDOf(String? HashAlgorithm)
            => HashAlgorithm switch {
                   "sha1"    => "1.3.14.3.2.26",
                   "sha256"  => OIDMap.Sha256,
                   "sha384"  => OIDMap.Sha384,
                   "sha512"  => OIDMap.Sha512,
                   _         => HashAlgorithm
               };

        /// <summary>
        /// A sign and a hexadecimal magnitude, as OpenSSL prints an INTEGER.
        /// </summary>
        private static BigInteger? Integer(String? Text)
            => Text switch {
                   null                         => null,
                   _ when Text.StartsWith('-')  => -BigInteger.Parse("0" + Text[1..], NumberStyles.HexNumber, CultureInfo.InvariantCulture),
                   _                            =>  BigInteger.Parse("0" + Text,      NumberStyles.HexNumber, CultureInfo.InvariantCulture)
               };

        #endregion

    }

}
