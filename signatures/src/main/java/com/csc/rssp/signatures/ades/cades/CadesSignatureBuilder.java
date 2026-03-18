package com.csc.rssp.signatures.ades.cades;

import com.csc.rssp.common.constants.SignedEnvelopeProperty;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.hsm.KeyManagementService;
import com.csc.rssp.signatures.ades.AdesBaselineBuilder;
import com.csc.rssp.signatures.ades.AdesSignatureRequest;
import com.csc.rssp.signatures.ades.OidRegistry;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.ess.ESSCertIDv2;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.IssuerSerial;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.springframework.stereotype.Component;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.*;

/**
 * SG-003 — CAdES baseline signature builder (ETSI EN 319 122-1).
 * Produces CMS SignedData with ESSCertIDv2 signed attribute for AdES-B-B compliance.
 *
 * Supported envelope properties:
 *   - detached  : signature separate from document (CMS detached)
 *   - attached  : document encapsulated inside SignedData (enveloping)
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class CadesSignatureBuilder implements AdesBaselineBuilder {

    private final KeyManagementService keyManagementService;

    @Override
    public byte[] sign(AdesSignatureRequest request) {
        try {
            boolean encapsulate = request.signedEnvelopeProperty() != SignedEnvelopeProperty.DETACHED;

            // Load signing certificate
            X509CertificateHolder signingCertHolder =
                    new X509CertificateHolder(request.signingCertificateDer());

            // Build certificate store
            List<X509Certificate> certList = new ArrayList<>();
            for (byte[] certDer : request.certificateChainDer()) {
                certList.add(loadCertificate(certDer));
            }
            JcaCertStore certStore = new JcaCertStore(certList);

            // Resolve algorithm OID for ContentSigner
            ASN1ObjectIdentifier algorithmOid = resolveSignAlgOid(request.signAlgorithm());

            // Build ContentSigner backed by KeyManagementService
            KeyManagementContentSigner contentSigner = new KeyManagementContentSigner(
                    keyManagementService,
                    request.credentialId(),
                    request.signAlgorithm(),
                    algorithmOid
            );

            // Build signed attributes including ESSCertIDv2
            DigestCalculatorProvider digestCalcProvider = new JcaDigestCalculatorProviderBuilder()
                    .setProvider("BC")
                    .build();

            AttributeTable signedAttrs = buildSignedAttributes(
                    request.signingCertificateDer(),
                    request.documentBytes(),
                    encapsulate
            );

            JcaSignerInfoGeneratorBuilder signerInfoBuilder =
                    new JcaSignerInfoGeneratorBuilder(digestCalcProvider);
            signerInfoBuilder.setSignedAttributeGenerator(
                    new DefaultSignedAttributeTableGenerator(signedAttrs));

            CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
            gen.addSignerInfoGenerator(signerInfoBuilder.build(contentSigner, signingCertHolder));
            gen.addCertificates(certStore);

            CMSTypedData cmsData = new CMSProcessableByteArray(request.documentBytes());
            CMSSignedData signedData = gen.generate(cmsData, encapsulate);

            byte[] encoded = signedData.getEncoded();
            log.debug("CAdES signature generated: credentialId={}, size={} bytes",
                    request.credentialId(), encoded.length);
            return encoded;

        } catch (CscException e) {
            throw e;
        } catch (Exception e) {
            log.error("CAdES signing failed for credentialId={}", request.credentialId(), e);
            throw CscException.serverError("CAdES signing failed: " + e.getMessage());
        }
    }

    /**
     * Build the AdES-B-B required signed attributes:
     *   - id-contentType
     *   - id-messageDigest  (SHA-256 of document)
     *   - id-signingTime    (current UTC)
     *   - id-aa-signingCertificateV2  (ESSCertIDv2)
     */
    private AttributeTable buildSignedAttributes(byte[] signingCertDer,
                                                  byte[] documentBytes,
                                                  boolean encapsulate) throws Exception {
        ASN1EncodableVector signedAttrs = new ASN1EncodableVector();

        // id-contentType = data (1.2.840.113549.1.7.1)
        signedAttrs.add(new org.bouncycastle.asn1.cms.Attribute(
                OidRegistry.id_contentType,
                new DERSet(OidRegistry.id_data)));

        // id-messageDigest = SHA-256(documentBytes)
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(documentBytes);
        signedAttrs.add(new org.bouncycastle.asn1.cms.Attribute(
                OidRegistry.id_messageDigest,
                new DERSet(new DEROctetString(digest))));

        // id-signingTime = now (UTC)
        signedAttrs.add(new org.bouncycastle.asn1.cms.Attribute(
                OidRegistry.id_signingTime,
                new DERSet(new DERUTCTime(new Date()))));

        // id-aa-signingCertificateV2 = ESSCertIDv2
        ESSCertIDv2 essCertId = buildEssCertIdV2(signingCertDer);
        org.bouncycastle.asn1.ess.SigningCertificateV2 signingCertV2 =
                new org.bouncycastle.asn1.ess.SigningCertificateV2(new ESSCertIDv2[]{essCertId});
        signedAttrs.add(new org.bouncycastle.asn1.cms.Attribute(
                OidRegistry.id_aaSigningCertificateV2,
                new DERSet(signingCertV2)));

        return new AttributeTable(signedAttrs);
    }

    /**
     * Construct ESSCertIDv2: SHA-256 hash of cert DER + IssuerSerial.
     */
    private ESSCertIDv2 buildEssCertIdV2(byte[] certDer) throws Exception {
        byte[] certHash = MessageDigest.getInstance("SHA-256").digest(certDer);

        X509CertificateHolder holder = new X509CertificateHolder(certDer);
        X500Name issuer = holder.getIssuer();
        BigInteger serial = holder.getSerialNumber();

        GeneralName generalName = new GeneralName(issuer);
        GeneralNames issuerGeneralNames = new GeneralNames(generalName);
        IssuerSerial issuerSerial = new IssuerSerial(issuerGeneralNames, serial);

        AlgorithmIdentifier sha256AlgId = new AlgorithmIdentifier(OidRegistry.id_sha256);
        return new ESSCertIDv2(sha256AlgId, certHash, issuerSerial);
    }

    private X509Certificate loadCertificate(byte[] certDer) throws Exception {
        java.security.cert.CertificateFactory cf =
                java.security.cert.CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certDer));
    }

    private ASN1ObjectIdentifier resolveSignAlgOid(String jcaAlgorithm) {
        return switch (jcaAlgorithm) {
            case "SHA256withRSA"         -> OidRegistry.id_rsaSha256;
            case "SHA384withRSA"         -> OidRegistry.id_rsaSha384;
            case "SHA512withRSA"         -> OidRegistry.id_rsaSha512;
            case "SHA256withECDSA"       -> OidRegistry.id_ecdsaSha256;
            case "SHA384withECDSA"       -> OidRegistry.id_ecdsaSha384;
            case "SHA256withRSAandMGF1"  -> OidRegistry.id_rsassaPss;
            default -> throw CscException.invalidRequest(
                    "Cannot resolve OID for algorithm: " + jcaAlgorithm);
        };
    }
}
