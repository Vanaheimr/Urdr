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

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;

using org.GraphDefined.Vanaheimr.Urdr.Asn1;
using org.GraphDefined.Vanaheimr.Urdr.Crypto;

#endregion

namespace org.GraphDefined.Vanaheimr.Urdr
{

    /// <summary>
    /// A TimeStampResponse (RFC 3161 §2.4.2) is sent by a Time Stamp Authority (TSA)
    /// in response to a TimeStampRequest.
    /// 
    ///  TimeStampResp ::= SEQUENCE {
    ///      status          PKIStatusInfo,
    ///      timeStampToken  TimeStampToken     OPTIONAL  -- ContentInfo (CMS)
    ///  }
    ///
    ///  TimeStampToken ::= ContentInfo
    ///      -- contentType is id-signedData
    ///      -- content is SignedData; eContent encapsulates DER(TSTInfo)
    /// </summary>
    public sealed class TimeStampResponse
    {
        public PKI_StatusInfo  Status            { get; }

        /// <summary>Pre-encoded DER bytes of the ContentInfo (TimeStampToken) or <c>null</c>.</summary>
        public Byte[]?        TimeStampToken    { get; }

        public TimeStampResponse(PKI_StatusInfo status, byte[]? token = null)
        {
            Status = status;
            TimeStampToken = token;
        }

        public byte[] Encode()
        {
            var w = new Asn1Writer();
            using (w.PushSequence())
            {
                Status.Encode(w);
                if (TimeStampToken is not null) w.WriteEncoded(TimeStampToken);
            }
            return w.ToArray();
        }

        public static TimeStampResponse Decode(ReadOnlySpan<byte> der)
        {

            var r      = new Asn1Reader(der);
            var seq    = r.ReadSequence();
            if (r.HasMore)
                throw new InvalidDataException("Trailing data after TimeStampResp.");

            var status = PKI_StatusInfo.Decode(ref seq);

            byte[]? token = null;
            if (seq.HasMore)
            {
                // Re-emit the remaining bytes verbatim as ContentInfo DER.
                var tlv = seq.ReadAny();
                var w = new Asn1Writer();
                w.WriteRawTlv(tlv.Tag, tlv.Content);
                token = w.ToArray();
            }

            if (seq.HasMore)
                throw new InvalidDataException("Trailing data after the TimeStampToken.");

            return new TimeStampResponse(status, token);

        }

        /// <summary>
        /// Extract the DER-encoded TSTInfo from a <c>granted</c> response.
        /// </summary>
        public byte[] ExtractTstInfoDer()
        {

            if (TimeStampToken is null)
                throw new InvalidOperationException("No TimeStampToken.");

            // TimeStampToken is ContentInfo:
            //   SEQUENCE { contentType OID, [0] EXPLICIT SignedData }
            //
            // SignedData ::= SEQUENCE {
            //   version, digestAlgorithms, encapContentInfo, [0] certificates?, [1] crls?, signerInfos
            // }
            //
            // encapContentInfo:
            //   SEQUENCE { eContentType OID, [0] EXPLICIT OCTET STRING eContent }
            // eContent OCTET STRING wraps DER(TSTInfo).

            var ci = new Asn1Reader(TimeStampToken).ReadSequence();
            _ = ci.ReadOid();                       // id-signedData
            var content0 = ci.ReadExplicit(0);      // [0] EXPLICIT
            var sd = content0.ReadSequence();       // SignedData
            _ = sd.ReadInteger();                   // version
            _ = sd.ReadSet();                       // digestAlgorithms
            var eci = sd.ReadSequence();            // EncapsulatedContentInfo
            _ = eci.ReadOid();                      // id-ct-TSTInfo
            var eContent0 = eci.ReadExplicit(0);    // [0] EXPLICIT
            var os = eContent0.ReadAny();           // OCTET STRING

            if (os.Tag != Asn1Writer.TagOctetString)
                throw new InvalidDataException("eContent is not OCTET STRING.");

            return os.Content.ToArray();

        }

        /// <summary>
        /// Verifiziert die CMS-Signatur des TimeStampTokens **vollständig** (RFC 5652 / RFC 3161 / RFC 5816)
        /// gegen ein explizit vertrautes (gepinntes) TSA-Zertifikat inklusive Signatur, SignedAttributes,
        /// MessageDigest, signingCertificateV2, Gültigkeit zum GenTime-Zeitpunkt und kritischer
        /// Time-Stamping-EKU. Wirft eine Ausnahme bei jedem Verifikationsfehler.
        /// </summary>
        /// <param name="trustedTsaCertificate">Das vertrauenswürdige TSA-Zertifikat (öffentlicher Teil).</param>
        /// <returns>Das verifizierte und geparste <see cref="TSTInfo"/>.</returns>
        public TSTInfo Verify(X509Certificate2 trustedTsaCertificate)
        {

            ArgumentNullException.ThrowIfNull(trustedTsaCertificate);

            var (signedCms, signerInfo) = DecodeAndValidateCmsEnvelope();

            var certCollection = new X509Certificate2Collection { trustedTsaCertificate };
            signerInfo.CheckSignature(certCollection, verifySignatureOnly: true);

            if (signerInfo.Certificate is X509Certificate2 embeddedSigner &&
                !CertificateEquals(embeddedSigner, trustedTsaCertificate))
            {
                throw new InvalidDataException("TimeStampToken wurde nicht vom erwarteten TSA-Zertifikat signiert.");
            }

            VerifySigningCertificateAttribute(signerInfo, trustedTsaCertificate);

            var tstInfo = DecodeTSTInfo(signedCms);
            ValidateTsaCertificate(trustedTsaCertificate, tstInfo.GenTime);

            return tstInfo;

        }

        /// <summary>
        /// Verifiziert die CMS-Signatur des TimeStampTokens **vollständig** (RFC 5652 / RFC 3161 / RFC 5816)
        /// inklusive Zertifikatskettenprüfung gegen die angegebenen vertrauenswürdigen Root-CAs
        /// (mit optionalen zusätzlichen Intermediate-Zertifikaten), signingCertificateV2, Gültigkeit zum
        /// GenTime-Zeitpunkt und kritischer Time-Stamping-EKU.
        /// </summary>
        /// <param name="trustedRootCertificates">Die vertrauenswürdigen Root-CA-Zertifikate (CustomRootTrust).</param>
        /// <param name="extraCertificates">Optionale zusätzliche Intermediate- oder Signer-Zertifikate (z. B. wenn das Token ohne eingebettete Zertifikate ausgestellt wurde).</param>
        /// <param name="revocationMode">Modus für die Zertifikatswiderrufsprüfung (Standard: <see cref="X509RevocationMode.NoCheck"/>).</param>
        /// <returns>Das verifizierte und geparste <see cref="TSTInfo"/>.</returns>
        public TSTInfo Verify(X509Certificate2Collection   trustedRootCertificates,
                              X509Certificate2Collection?  extraCertificates   = null,
                              X509RevocationMode           revocationMode      = X509RevocationMode.NoCheck)
        {

            ArgumentNullException.ThrowIfNull(trustedRootCertificates);

            if (trustedRootCertificates.Count == 0)
                throw new ArgumentException("Mindestens ein vertrauenswürdiges Root-CA-Zertifikat ist erforderlich.", nameof(trustedRootCertificates));

            var (signedCms, signerInfo) = DecodeAndValidateCmsEnvelope();

            var extraStore = new X509Certificate2Collection();
            extraStore.AddRange(signedCms.Certificates);
            if (extraCertificates is not null)
                extraStore.AddRange(extraCertificates);
            extraStore.AddRange(trustedRootCertificates);

            signerInfo.CheckSignature(extraStore, verifySignatureOnly: true);

            var signerCert = FindSignerCertificate(signerInfo, extraStore)
                ?? throw new InvalidDataException("Kein Signer-Zertifikat im TimeStampToken oder Extra-Store gefunden.");

            VerifySigningCertificateAttribute(signerInfo, signerCert);

            var tstInfo = DecodeTSTInfo(signedCms);
            ValidateTsaCertificate(signerCert, tstInfo.GenTime);
            ValidateCertificateChain(signerCert, tstInfo.GenTime, trustedRootCertificates, extraStore, revocationMode);

            return tstInfo;

        }

        /// <summary>
        /// Nicht-werfende Variante gegen ein gepinntes TSA-Zertifikat – ideal für produktiven Code.
        /// </summary>
        public bool TryVerify(X509Certificate2                  trustedTsaCertificate,
                              [NotNullWhen(true)] out TSTInfo?  tstInfo,
                              out String?                       errorMessage)
        {

            tstInfo = null;
            errorMessage = null;

            try
            {
                tstInfo = Verify(trustedTsaCertificate);
                return true;
            }
            catch (Exception ex)
            {
                errorMessage = ex.Message;
                return false;
            }

        }

        /// <summary>
        /// Nicht-werfende Variante mit Zertifikatskettenprüfung gegen vertrauenswürdige Root-CAs.
        /// </summary>
        public bool TryVerify(X509Certificate2Collection        trustedRootCertificates,
                              [NotNullWhen(true)] out TSTInfo?  tstInfo,
                              out String?                       errorMessage,
                              X509Certificate2Collection?       extraCertificates   = null,
                              X509RevocationMode                revocationMode      = X509RevocationMode.NoCheck)
        {

            tstInfo = null;
            errorMessage = null;

            try
            {
                tstInfo = Verify(trustedRootCertificates, extraCertificates, revocationMode);
                return true;
            }
            catch (Exception ex)
            {
                errorMessage = ex.Message;
                return false;
            }

        }

        private (SignedCms SignedCms, SignerInfo SignerInfo) DecodeAndValidateCmsEnvelope()
        {
            if (Status.Status is not (PKI_Status.Granted or PKI_Status.GrantedWithMods))
                throw new InvalidOperationException(
                    $"TSA hat die Anfrage abgelehnt: {Status.Status} – {Status.StatusText}");

            if (TimeStampToken is null)
                throw new InvalidOperationException("TimeStampResponse enthält kein TimeStampToken.");

            var signedCms = new SignedCms();
            signedCms.Decode(TimeStampToken);

            if (signedCms.SignerInfos.Count != 1)
                throw new InvalidDataException("Keine eindeutige SignerInfo im TimeStampToken gefunden.");

            if (signedCms.ContentInfo.ContentType.Value != OIDMap.IdCtTstInfo)
                throw new InvalidDataException("Falscher ContentType – kein id-ct-TSTInfo.");

            return (signedCms, signedCms.SignerInfos[0]);
        }

        private static TSTInfo DecodeTSTInfo(SignedCms signedCms)
        {
            var tstInfo = TSTInfo.Decode(signedCms.ContentInfo.Content);

            // RFC 3161 §2.4.2 only defines version 1: what another one means, nobody can tell.
            if (tstInfo.Version != 1)
                throw new InvalidDataException($"Unsupported TSTInfo version {tstInfo.Version}.");

            return tstInfo;
        }

        private static void ValidateCertificateChain(
            X509Certificate2            signerCertificate,
            DateTime                    genTime,
            X509Certificate2Collection  trustedRootCertificates,
            X509Certificate2Collection  extraStore,
            X509RevocationMode          revocationMode)
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode               = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.AddRange(trustedRootCertificates);
            chain.ChainPolicy.ExtraStore.AddRange(extraStore);
            chain.ChainPolicy.VerificationTime        = DateTime.SpecifyKind(genTime, DateTimeKind.Utc);
            chain.ChainPolicy.VerificationTimeIgnored = false;
            chain.ChainPolicy.RevocationMode          = revocationMode;
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid(OIDMap.EkuTimeStamping));

            if (!chain.Build(signerCertificate))
            {
                var reasons = String.Join(
                    ", ",
                    chain.ChainStatus.Select(s => $"{s.Status}: {s.StatusInformation?.Trim()}"));

                throw new InvalidDataException($"TSA-Zertifikatskette konnte nicht validiert werden: {reasons}");
            }

            if (chain.ChainElements.Count == 0)
                throw new InvalidDataException("TSA-Zertifikatskette ist leer.");

            var rootElement = chain.ChainElements[^1].Certificate;
            var anchored = trustedRootCertificates
                .Cast<X509Certificate2>()
                .Any(root => CertificateEquals(root, rootElement));

            if (!anchored)
                throw new InvalidDataException("TSA-Zertifikatskette endet nicht in einem vertrauenswürdigen Root-CA-Zertifikat.");
        }

        private static void VerifySigningCertificateAttribute(
            SignerInfo        signerInfo,
            X509Certificate2  signerCertificate)
        {
            CryptographicAttributeObject? attrV2 = null;
            CryptographicAttributeObject? attrV1 = null;

            foreach (var attr in signerInfo.SignedAttributes)
            {
                if (attr.Oid.Value == OIDMap.IdAaSigningCertificateV2)
                    attrV2 = attr;
                else if (attr.Oid.Value == OIDMap.IdAaSigningCertificate)
                    attrV1 = attr;
            }

            if (attrV2 is not null)
            {
                VerifySigningCertificateV2(attrV2, signerCertificate);
                return;
            }

            if (attrV1 is not null)
            {
                VerifySigningCertificateV1(attrV1, signerCertificate);
                return;
            }

            throw new InvalidDataException("TimeStampToken enthält kein signingCertificateV2-Attribut (RFC 5816).");
        }

        private static void VerifySigningCertificateV2(
            CryptographicAttributeObject  attribute,
            X509Certificate2              signerCertificate)
        {
            if (attribute.Values.Count != 1)
                throw new InvalidDataException("signingCertificateV2 muss genau einen Wert enthalten.");

            var r = new Asn1Reader(attribute.Values[0].RawData);
            var signingCertV2 = r.ReadSequence();
            var certs = signingCertV2.ReadSequence();
            if (!certs.HasMore)
                throw new InvalidDataException("signingCertificateV2 enthält keine ESSCertIDv2-Einträge.");

            // RFC 5816 §4: The first certificate identified in certs MUST be the signer's certificate.
            var ess = certs.ReadSequence();

            string hashAlgOid = OIDMap.Sha256;
            if (ess.PeekTag() == Asn1Writer.TagSequence)
            {
                var alg = AlgorithmIdentifier.Decode(ref ess);
                hashAlgOid = alg.Algorithm;
            }

            var certHash = ess.ReadExpected(Asn1Writer.TagOctetString).Content;

            byte[] expectedHash = hashAlgOid switch
            {
                OIDMap.Sha256 => SHA256.HashData(signerCertificate.RawData),
                OIDMap.Sha384 => SHA384.HashData(signerCertificate.RawData),
                OIDMap.Sha512 => SHA512.HashData(signerCertificate.RawData),
                _ => throw new InvalidDataException($"Nicht unterstützter Hash-Algorithmus '{hashAlgOid}' in signingCertificateV2.")
            };

            if (certHash.Length != expectedHash.Length ||
                !CryptographicOperations.FixedTimeEquals(certHash, expectedHash))
            {
                throw new InvalidDataException("signingCertificateV2 certHash stimmt nicht mit dem Signer-Zertifikat überein.");
            }

            if (ess.HasMore)
                VerifyIssuerSerial(ref ess, signerCertificate);
        }

        private static void VerifySigningCertificateV1(
            CryptographicAttributeObject  attribute,
            X509Certificate2              signerCertificate)
        {
            if (attribute.Values.Count != 1)
                throw new InvalidDataException("signingCertificate muss genau einen Wert enthalten.");

            var r = new Asn1Reader(attribute.Values[0].RawData);
            var signingCert = r.ReadSequence();
            var certs = signingCert.ReadSequence();
            if (!certs.HasMore)
                throw new InvalidDataException("signingCertificate enthält keine ESSCertID-Einträge.");

            var ess = certs.ReadSequence();
            var certHash = ess.ReadExpected(Asn1Writer.TagOctetString).Content;
            var expectedHash = SHA1.HashData(signerCertificate.RawData);

            if (certHash.Length != expectedHash.Length ||
                !CryptographicOperations.FixedTimeEquals(certHash, expectedHash))
            {
                throw new InvalidDataException("signingCertificate certHash stimmt nicht mit dem Signer-Zertifikat überein.");
            }

            if (ess.HasMore)
                VerifyIssuerSerial(ref ess, signerCertificate);
        }

        private static void VerifyIssuerSerial(ref Asn1Reader ess, X509Certificate2 signerCertificate)
        {
            var issuerSerial = ess.ReadSequence();
            _ = issuerSerial.ReadSequence(); // GeneralNames
            var serialTlv = issuerSerial.ReadExpected(Asn1Writer.TagInteger);

            var certInfo = CertificateInfo.Parse(signerCertificate.RawData);
            if (!serialTlv.Content.SequenceEqual(certInfo.SerialBytes))
                throw new InvalidDataException("IssuerSerial in signingCertificateV2 stimmt nicht mit der Seriennummer des Signer-Zertifikats überein.");
        }

        internal static X509Certificate2? FindSignerCertificate(
            SignerInfo                  signerInfo,
            X509Certificate2Collection  candidates)
        {
            if (signerInfo.Certificate is X509Certificate2 embedded)
                return embedded;

            if (signerInfo.SignerIdentifier.Type == SubjectIdentifierType.IssuerAndSerialNumber &&
                signerInfo.SignerIdentifier.Value is X509IssuerSerial issuerSerial)
            {
                byte[]? expectedIssuerRaw = null;
                try
                {
                    expectedIssuerRaw = new X500DistinguishedName(issuerSerial.IssuerName).RawData;
                }
                catch
                {
                    // Fall back to string comparison below.
                }

                foreach (var candidate in candidates)
                {
                    if (!String.Equals(candidate.SerialNumber, issuerSerial.SerialNumber, StringComparison.OrdinalIgnoreCase))
                        continue;

                    if (expectedIssuerRaw is not null && candidate.IssuerName.RawData.SequenceEqual(expectedIssuerRaw))
                        return candidate;

                    if (String.Equals(candidate.Issuer, issuerSerial.IssuerName, StringComparison.OrdinalIgnoreCase))
                        return candidate;
                }
            }
            else if (signerInfo.SignerIdentifier.Type == SubjectIdentifierType.SubjectKeyIdentifier &&
                     signerInfo.SignerIdentifier.Value is String ski)
            {
                foreach (var candidate in candidates)
                {
                    var ext = candidate.Extensions
                        .OfType<X509SubjectKeyIdentifierExtension>()
                        .FirstOrDefault();

                    if (ext is not null &&
                        String.Equals(ext.SubjectKeyIdentifier, ski, StringComparison.OrdinalIgnoreCase))
                    {
                        return candidate;
                    }
                }
            }

            return null;
        }

        private static bool CertificateEquals(X509Certificate2 left, X509Certificate2 right)
        {
            Span<byte> leftHash = stackalloc byte[SHA256.HashSizeInBytes];
            Span<byte> rightHash = stackalloc byte[SHA256.HashSizeInBytes];

            if (!SHA256.TryHashData(left.RawData, leftHash, out var leftWritten) ||
                !SHA256.TryHashData(right.RawData, rightHash, out var rightWritten) ||
                leftWritten != SHA256.HashSizeInBytes ||
                rightWritten != SHA256.HashSizeInBytes)
            {
                return false;
            }

            return CryptographicOperations.FixedTimeEquals(leftHash, rightHash);
        }

        internal static void ValidateTsaCertificate(X509Certificate2 certificate, DateTime genTime)
        {
            var at = DateTime.SpecifyKind(genTime, DateTimeKind.Utc);
            if (at < certificate.NotBefore.ToUniversalTime() ||
                at > certificate.NotAfter.ToUniversalTime())
            {
                throw new InvalidDataException("TSA-Zertifikat war zum GenTime-Zeitpunkt nicht gültig.");
            }

            ValidateTsaKeyUsage(certificate);
        }

        /// <summary>
        /// RFC 3161 §2.3: A critical extended key usage with id-kp-timeStamping as its only purpose.
        /// </summary>
        internal static void ValidateTsaKeyUsage(X509Certificate2 certificate)
        {
            var eku = certificate.Extensions
                .OfType<X509EnhancedKeyUsageExtension>()
                .SingleOrDefault();

            if (eku is null)
                throw new InvalidDataException("TSA-Zertifikat enthält keine Extended-Key-Usage-Erweiterung.");

            if (!eku.Critical)
                throw new InvalidDataException("TSA-Zertifikat muss eine kritische Extended-Key-Usage-Erweiterung enthalten.");

            var purposes = eku.EnhancedKeyUsages
                .Cast<Oid>()
                .ToArray();

            if (!purposes.Any(oid => oid.Value == OIDMap.EkuTimeStamping))
                throw new InvalidDataException("TSA-Zertifikat enthält nicht die Time-Stamping-EKU.");

            // RFC 3161 §2.3: The key is reserved for time-stamping, and nothing else.
            if (purposes.Length != 1)
                throw new InvalidDataException("TSA-Zertifikat darf neben der Time-Stamping-EKU keine weiteren Verwendungszwecke enthalten.");
        }

    }

}
