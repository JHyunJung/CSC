package com.csc.rssp.signatures.timestamp;

import com.csc.rssp.cert.CaKeyPair;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.signatures.ades.OidRegistry;
import com.csc.rssp.signatures.algorithm.SignAlgorithmMapper;
import com.csc.rssp.signatures.dto.TimestampRequest;
import com.csc.rssp.signatures.dto.TimestampResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.SignerInfoGenerator;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.*;
import org.springframework.stereotype.Service;

import java.math.BigInteger;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * SG-008 — RFC 3161 timestamp token service.
 * Acts as an internal TSA (Timestamp Authority) using the CA keypair.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class TimestampService {

    private static final AtomicLong SERIAL_COUNTER = new AtomicLong(1L);

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private final CaKeyPair caKeyPair;

    /**
     * Generate an RFC 3161 timestamp token for the given hash.
     */
    public TimestampResponse timestamp(TimestampRequest request) {
        try {
            // SIG-H5: field renamed from hashAlgorithmOID to hashAlgo
            if (!SignAlgorithmMapper.isHashSupported(request.hashAlgo())) {
                throw CscException.invalidRequest(
                        "Unsupported hashAlgo: " + request.hashAlgo());
            }

            byte[] hashBytes = Base64.getDecoder().decode(request.hash());
            ASN1ObjectIdentifier hashAlgOid = OidRegistry.hashOidFromString(request.hashAlgo());

            // Build TSP request
            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            reqGen.setCertReq(true);

            // SIG-M7: use client-supplied nonce if present, otherwise generate one
            BigInteger nonce;
            if (request.nonce() != null && !request.nonce().isBlank()) {
                nonce = new BigInteger(request.nonce());
            } else {
                nonce = BigInteger.valueOf(SERIAL_COUNTER.getAndIncrement());
            }

            TimeStampRequest tsReq = reqGen.generate(hashAlgOid, hashBytes, nonce);

            // Build TSA certificate
            X509Certificate tsaCert = buildTsaCertificate();
            JcaCertStore certStore = new JcaCertStore(List.of(tsaCert));

            DigestCalculatorProvider digestCalcProvider = new JcaDigestCalculatorProviderBuilder()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .build();
            // DigestCalculator for SHA-256 (used by TSA to compute the MessageImprint hash)
            DigestCalculator sha256DigestCalc = digestCalcProvider.get(
                    new org.bouncycastle.asn1.x509.AlgorithmIdentifier(OidRegistry.id_sha256));

            SignerInfoGenerator signerInfoGen = new JcaSimpleSignerInfoGeneratorBuilder()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .build("SHA256withRSA", caKeyPair.getPrivateKey(), tsaCert);

            TimeStampTokenGenerator tokenGen = new TimeStampTokenGenerator(
                    signerInfoGen, sha256DigestCalc, OidRegistry.id_tsaPolicy);
            tokenGen.addCertificates(certStore);

            TimeStampToken token = tokenGen.generate(tsReq,
                    BigInteger.valueOf(SERIAL_COUNTER.getAndIncrement()),
                    Date.from(Instant.now()));

            byte[] tokenDer = token.getEncoded();
            String tokenBase64 = Base64.getEncoder().encodeToString(tokenDer);

            log.info("RFC 3161 timestamp token generated, size={} bytes", tokenDer.length);
            return new TimestampResponse(tokenBase64);

        } catch (CscException e) {
            throw e;
        } catch (Exception e) {
            log.error("Timestamp generation failed", e);
            throw CscException.serverError("Timestamp generation failed: " + e.getMessage());
        }
    }

    /**
     * Build an X.509 certificate for the TSA from the CA keypair.
     * For v1 we use the CA certificate itself as the TSA certificate.
     */
    private X509Certificate buildTsaCertificate() throws Exception {
        // Build a self-signed certificate for the TSA
        org.bouncycastle.asn1.x500.X500Name tsaDn =
                new org.bouncycastle.asn1.x500.X500Name("CN=CSC RSSP TSA,O=CSC RSSP,C=KR");
        org.bouncycastle.asn1.x500.X500Name issuerDn =
                new org.bouncycastle.asn1.x500.X500Name("CN=CSC RSSP Root CA,O=CSC RSSP,C=KR");

        java.math.BigInteger serial = new java.math.BigInteger(128, new java.security.SecureRandom()).abs();
        java.util.Date notBefore = Date.from(Instant.now().minusSeconds(60));
        java.util.Date notAfter = Date.from(Instant.now().plusSeconds(365L * 24 * 3600));

        org.bouncycastle.cert.X509v3CertificateBuilder certBuilder =
                new org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
                        issuerDn, serial, notBefore, notAfter, tsaDn, caKeyPair.getPublicKey());

        // Extended Key Usage: id-kp-timeStamping
        certBuilder.addExtension(
                org.bouncycastle.asn1.x509.Extension.extendedKeyUsage, true,
                new org.bouncycastle.asn1.x509.ExtendedKeyUsage(
                        org.bouncycastle.asn1.x509.KeyPurposeId.id_kp_timeStamping));

        certBuilder.addExtension(
                org.bouncycastle.asn1.x509.Extension.basicConstraints, false,
                new org.bouncycastle.asn1.x509.BasicConstraints(false));

        org.bouncycastle.operator.ContentSigner signer =
                new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withRSA")
                        .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                        .build(caKeyPair.getPrivateKey());

        return new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .getCertificate(certBuilder.build(signer));
    }
}
