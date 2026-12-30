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
using System.Security.Cryptography.X509Certificates;
using org.GraphDefined.Vanaheimr.Urdr.Asn1;
using org.GraphDefined.Vanaheimr.Urdr.Crypto;

#endregion

namespace org.GraphDefined.Vanaheimr.Urdr.Tests
{

    internal sealed class TestCertificate : IDisposable
    {
        public X509Certificate2 Certificate { get; }
        public AsymmetricAlgorithm PrivateKey { get; }
        public CertificateInfo Info { get; }

        private TestCertificate(X509Certificate2 certificate, AsymmetricAlgorithm privateKey)
        {
            Certificate = certificate;
            PrivateKey = privateKey;
            Info = CertificateInfo.Parse(certificate.RawData);
        }

        public static TestCertificate CreateRsa()
        {
            var rsa = RSA.Create(2048);
            return new TestCertificate(CreateCertificate(rsa), rsa);
        }

        public static TestCertificate CreateEcdsa(params string[] ekuOids)
        {
            var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            return new TestCertificate(CreateCertificate(ecdsa, ekuOids), ecdsa);
        }

        private static X509Certificate2 CreateCertificate(RSA rsa)
        {
            var request = new CertificateRequest(
                "CN=Unit Test TSA, O=OpenChargingCloud, C=DE",
                rsa,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);

            AddTsaExtensions(request);
            return request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddMinutes(-5),
                DateTimeOffset.UtcNow.AddDays(1));
        }

        private static X509Certificate2 CreateCertificate(ECDsa ecdsa, string[] ekuOids)
        {
            var request = new CertificateRequest(
                "CN=Unit Test TSA, O=OpenChargingCloud, C=DE",
                ecdsa,
                HashAlgorithmName.SHA256);

            AddTsaExtensions(request, ekuOids);
            return request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddMinutes(-5),
                DateTimeOffset.UtcNow.AddDays(1));
        }

        private static void AddTsaExtensions(CertificateRequest request, params string[] ekuOids)
        {
            var purposes = new OidCollection();
            foreach (var oid in ekuOids.Length > 0 ? ekuOids : ["1.3.6.1.5.5.7.3.8"])
                purposes.Add(new Oid(oid));

            request.CertificateExtensions.Add(
                new X509BasicConstraintsExtension(
                    certificateAuthority: false,
                    hasPathLengthConstraint: false,
                    pathLengthConstraint: 0,
                    critical: true));

            request.CertificateExtensions.Add(
                new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));

            request.CertificateExtensions.Add(
                new X509EnhancedKeyUsageExtension(
                    purposes,
                    critical: true));
        }

        public void Dispose()
        {
            Certificate.Dispose();
            PrivateKey.Dispose();
        }
    }

    internal sealed class TestCertificateChain : IDisposable
    {
        public X509Certificate2 RootCertificate         { get; }
        public X509Certificate2 IntermediateCertificate { get; }
        public X509Certificate2 LeafCertificate         { get; }
        public AsymmetricAlgorithm LeafPrivateKey       { get; }
        public CertificateInfo IntermediateInfo         { get; }
        public CertificateInfo LeafInfo                 { get; }

        private TestCertificateChain(
            X509Certificate2    rootCertificate,
            X509Certificate2    intermediateCertificate,
            X509Certificate2    leafCertificate,
            AsymmetricAlgorithm leafPrivateKey)
        {
            RootCertificate         = rootCertificate;
            IntermediateCertificate = intermediateCertificate;
            LeafCertificate         = leafCertificate;
            LeafPrivateKey          = leafPrivateKey;
            IntermediateInfo        = CertificateInfo.Parse(intermediateCertificate.RawData);
            LeafInfo                = CertificateInfo.Parse(leafCertificate.RawData);
        }

        public static TestCertificateChain Create(
            DateTimeOffset? notBefore          = null,
            DateTimeOffset? notAfter           = null,
            bool            criticalEku        = true,
            bool            includeTimeStampEku = true,
            string          rootCn             = "Unit Test Root CA")
        {
            var nb = notBefore ?? DateTimeOffset.UtcNow.AddDays(-1);
            var na = notAfter  ?? DateTimeOffset.UtcNow.AddDays(30);

            using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var rootReq = new CertificateRequest($"CN={rootCn}, O=OpenChargingCloud, C=DE", rootKey, HashAlgorithmName.SHA256);
            rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 1, critical: true));
            rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
            rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
            var rootCert = rootReq.CreateSelfSigned(nb.AddDays(-1), na.AddDays(365));

            using var interKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var interReq = new CertificateRequest("CN=Unit Test Intermediate CA, O=OpenChargingCloud, C=DE", interKey, HashAlgorithmName.SHA256);
            interReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, critical: true));
            interReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
            interReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(interReq.PublicKey, false));
            interReq.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(rootCert, includeKeyIdentifier: true, includeIssuerAndSerial: false));
            var interSerial = new byte[8];
            RandomNumberGenerator.Fill(interSerial);
            interSerial[0] &= 0x7F;
            if (interSerial.All(b => b == 0)) interSerial[^1] = 1;
            using var interCertWithKey = interReq.Create(rootCert, nb.AddHours(-1), na.AddDays(180), interSerial);
            using var interSigner = interCertWithKey.CopyWithPrivateKey(interKey);
            var interCert = X509CertificateLoader.LoadCertificate(interCertWithKey.RawData);

            var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var leafReq = new CertificateRequest("CN=Unit Test Chain TSA, O=OpenChargingCloud, C=DE", leafKey, HashAlgorithmName.SHA256);
            leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: true));
            leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
            if (includeTimeStampEku)
            {
                leafReq.CertificateExtensions.Add(
                    new X509EnhancedKeyUsageExtension(
                        new OidCollection { new("1.3.6.1.5.5.7.3.8", "Time Stamping") },
                        critical: criticalEku));
            }
            leafReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafReq.PublicKey, false));
            leafReq.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(interCert, includeKeyIdentifier: true, includeIssuerAndSerial: false));

            var leafSerial = new byte[8];
            RandomNumberGenerator.Fill(leafSerial);
            leafSerial[0] &= 0x7F;
            if (leafSerial.All(b => b == 0)) leafSerial[^1] = 2;
            var leafCert = leafReq.Create(interSigner, nb, na, leafSerial);

            var rootPublic = X509CertificateLoader.LoadCertificate(rootCert.RawData);
            rootCert.Dispose();

            return new TestCertificateChain(rootPublic, interCert, leafCert, leafKey);
        }

        public void Dispose()
        {
            RootCertificate.Dispose();
            IntermediateCertificate.Dispose();
            LeafCertificate.Dispose();
            LeafPrivateKey.Dispose();
        }
    }

    /// <summary>
    /// Issues tokens a <see cref="TimeStampAuthority"/> refuses to issue, for the tests of the verifier.
    /// </summary>
    internal static class UncheckedTSA
    {
        public static TimeStampResponse Issue(TimeStampRequest               request,
                                              CertificateInfo                cert,
                                              AsymmetricAlgorithm            key,
                                              IEnumerable<CertificateInfo>?  chain   = null)
        {
            var tstInfo = new TSTInfo(
                OIDMap.DefaultTsaPolicy,
                request.MessageImprint,
                serialNumber: 1,
                genTime:      DateTime.UtcNow,
                nonce:        request.Nonce);

            return new TimeStampResponse(
                new PKI_StatusInfo(PKI_Status.Granted),
                new CmsSignedDataBuilder(cert, key, certificateChain: chain).Build(tstInfo.Encode(), includeCert: true));
        }
    }

    internal sealed class FakeTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;

        public FakeTimeProvider(DateTimeOffset utcNow)
        {
            _utcNow = utcNow.ToUniversalTime();
        }

        public void SetUtcNow(DateTimeOffset utcNow)
            => _utcNow = utcNow.ToUniversalTime();

        public override DateTimeOffset GetUtcNow()
            => _utcNow;
    }

}
