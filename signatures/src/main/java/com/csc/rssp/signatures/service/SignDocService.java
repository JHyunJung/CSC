package com.csc.rssp.signatures.service;

import com.csc.rssp.cert.CertificateService;
import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.constants.SignedEnvelopeProperty;
import com.csc.rssp.common.dto.signatures.SignDocRequest;
import com.csc.rssp.common.dto.signatures.SignDocResponse;
import com.csc.rssp.common.entity.Certificate;
import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.service.CredentialAccessValidator;
import com.csc.rssp.credentials.service.SadValidator;
import com.csc.rssp.signatures.ades.AdesBaselineBuilder;
import com.csc.rssp.signatures.ades.AdesSignatureRequest;
import com.csc.rssp.signatures.ades.cades.CadesSignatureBuilder;
import com.csc.rssp.signatures.ades.jades.JadesSignatureBuilder;
import com.csc.rssp.signatures.ades.pades.PadesSignatureBuilder;
import com.csc.rssp.signatures.ades.xades.XadesSignatureBuilder;
import com.csc.rssp.signatures.algorithm.SignAlgorithmMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * SG-007 — signDoc orchestration service.
 * Routes each document to the appropriate AdES format builder based on signatureFormat.
 * Supports multi-document signing with a single SAD (SG-009).
 * Supports both documents and documentDigests input modes (SIG-C2).
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SignDocService {

    private final CredentialAccessValidator credentialAccessValidator;
    private final SadValidator sadValidator;
    private final CertificateService certificateService;
    private final CadesSignatureBuilder cadesSignatureBuilder;
    private final PadesSignatureBuilder padesSignatureBuilder;
    private final XadesSignatureBuilder xadesSignatureBuilder;
    private final JadesSignatureBuilder jadesSignatureBuilder;

    /**
     * Sign one or more documents with the specified AdES format.
     * Supports multi-document via a single SAD (SG-009).
     * Supports documents and documentDigests input modes (SIG-C2).
     *
     * @param request             the signDoc request
     * @param authenticatedUserId the JWT subject (authenticated user ID)
     */
    public SignDocResponse signDoc(SignDocRequest request, String authenticatedUserId) {
        // SIG-H1: Reject asynchronous operation mode
        if ("A".equalsIgnoreCase(request.operationMode())) {
            log.warn("Asynchronous operation mode rejected for signDoc");
            throw CscException.notSupported("asynchronous operation mode");
        }

        // SIG-C2: Validate input mode — exactly one of documents or documentDigests must be present
        boolean hasDocuments = request.documents() != null && !request.documents().isEmpty();
        boolean hasDigests = request.documentDigests() != null && !request.documentDigests().isEmpty();
        if (!hasDocuments && !hasDigests) {
            throw CscException.invalidRequest("Either documents or documentDigests must be provided");
        }
        if (hasDocuments && hasDigests) {
            throw CscException.invalidRequest("Cannot provide both documents and documentDigests");
        }

        log.debug("signDoc requested: credentialID={}, documentsMode={}", request.credentialID(), hasDocuments);

        // SIG-H3: Warn if both credentialID and signatureQualifier are provided (v1: log only)
        if (request.credentialID() != null && request.signatureQualifier() != null) {
            log.warn("Both credentialID and signatureQualifier provided; credentialID takes precedence");
        }

        // 1. Resolve and validate credential (ownership + key status)
        Credential credential = credentialAccessValidator.validateWithCertificates(
                request.credentialID(), authenticatedUserId);

        // 2. Validate SAD
        if (request.SAD() != null && !request.SAD().isBlank()) {
            sadValidator.validateAndConsume(request.SAD(), request.credentialID());
        } else {
            throw CscException.invalidSad("SAD is required for signDoc");
        }

        // 3. Load signing certificate and chain
        List<Certificate> certEntities = certificateService.getCertificateChain(credential.getId());
        if (certEntities.isEmpty()) {
            throw CscException.invalidRequest("No certificates found for credential: "
                    + request.credentialID());
        }

        byte[] signingCertDer = certEntities.get(0).getCertDer();
        List<byte[]> certChainDer = certEntities.stream()
                .map(Certificate::getCertDer)
                .collect(Collectors.toList());

        // 4. Determine signAlgo from credential or request
        String signAlgoOid = determineSignAlgo(credential, request, hasDocuments);
        String jcaAlgorithm = SignAlgorithmMapper.toJcaAlgorithm(signAlgoOid);

        // 5. Sign each document or digest entry
        List<String> documentWithSignature = new ArrayList<>();
        List<String> signatureObjects = new ArrayList<>();
        boolean hasDocWithSig = false;
        boolean hasSigObjects = false;

        if (hasDocuments) {
            for (SignDocRequest.DocumentEntry entry : request.documents()) {
                byte[] documentBytes;
                try {
                    documentBytes = Base64.getDecoder().decode(entry.document());
                } catch (IllegalArgumentException e) {
                    throw CscException.invalidRequest("Invalid Base64 document content");
                }

                String format = entry.signatureFormat() != null
                        ? entry.signatureFormat()
                        : CscConstants.FORMAT_CADES;
                SignedEnvelopeProperty envelopeProperty = entry.signedEnvelopeProperty() != null
                        ? SignedEnvelopeProperty.fromValue(entry.signedEnvelopeProperty())
                        : defaultEnvelopeProperty(format);
                String conformanceLevel = entry.conformanceLevel() != null
                        ? entry.conformanceLevel()
                        : CscConstants.CONFORMANCE_ADES_B_B;
                String entryAlgo = entry.signAlgo() != null
                        ? SignAlgorithmMapper.toJcaAlgorithm(entry.signAlgo())
                        : jcaAlgorithm;

                AdesSignatureRequest adesRequest = new AdesSignatureRequest(
                        documentBytes,
                        signingCertDer,
                        certChainDer,
                        credential.getId(),
                        entryAlgo,
                        request.signatureQualifier(),
                        conformanceLevel,
                        envelopeProperty
                );

                log.debug("AdES format selected: format={}, credentialID={}", format, request.credentialID());
                byte[] result = selectBuilder(format).sign(adesRequest);
                String resultBase64 = Base64.getEncoder().encodeToString(result);

                if (envelopeProperty == SignedEnvelopeProperty.DETACHED) {
                    signatureObjects.add(resultBase64);
                    hasSigObjects = true;
                } else {
                    documentWithSignature.add(resultBase64);
                    hasDocWithSig = true;
                }
            }

            log.info("signDoc completed: credentialID={}, documents={}, format={}",
                    request.credentialID(), request.documents().size(),
                    request.documents().get(0).signatureFormat());
        } else {
            // documentDigests mode — sign pre-computed hashes via CAdES detached
            for (SignDocRequest.DocumentDigestEntry entry : request.documentDigests()) {
                String format = entry.signatureFormat() != null
                        ? entry.signatureFormat()
                        : CscConstants.FORMAT_CADES;
                SignedEnvelopeProperty envelopeProperty = entry.signedEnvelopeProperty() != null
                        ? SignedEnvelopeProperty.fromValue(entry.signedEnvelopeProperty())
                        : SignedEnvelopeProperty.DETACHED;
                String conformanceLevel = entry.conformanceLevel() != null
                        ? entry.conformanceLevel()
                        : CscConstants.CONFORMANCE_ADES_B_B;
                String entryAlgo = entry.signAlgo() != null
                        ? SignAlgorithmMapper.toJcaAlgorithm(entry.signAlgo())
                        : jcaAlgorithm;

                // For each hash in this digest entry, produce a separate signature
                for (String hashBase64 : entry.hashes()) {
                    byte[] hashBytes;
                    try {
                        hashBytes = Base64.getDecoder().decode(hashBase64);
                    } catch (IllegalArgumentException e) {
                        throw CscException.invalidHash("Invalid Base64 hash value in documentDigests");
                    }

                    AdesSignatureRequest adesRequest = new AdesSignatureRequest(
                            hashBytes,
                            signingCertDer,
                            certChainDer,
                            credential.getId(),
                            entryAlgo,
                            request.signatureQualifier(),
                            conformanceLevel,
                            envelopeProperty
                    );

                    byte[] result = selectBuilder(format).sign(adesRequest);
                    String resultBase64 = Base64.getEncoder().encodeToString(result);

                    // documentDigests always produce detached signature objects
                    signatureObjects.add(resultBase64);
                    hasSigObjects = true;
                }
            }

            log.info("signDoc completed (digest mode): credentialID={}, digestEntries={}",
                    request.credentialID(), request.documentDigests().size());
        }

        return new SignDocResponse(
                hasDocWithSig ? documentWithSignature : null,
                hasSigObjects ? signatureObjects : null,
                UUID.randomUUID().toString(),
                null
        );
    }

    private AdesBaselineBuilder selectBuilder(String format) {
        return switch (format) {
            case CscConstants.FORMAT_CADES -> cadesSignatureBuilder;
            case CscConstants.FORMAT_PADES -> padesSignatureBuilder;
            case CscConstants.FORMAT_XADES -> xadesSignatureBuilder;
            case CscConstants.FORMAT_JADES -> jadesSignatureBuilder;
            default -> throw CscException.invalidRequest("Unsupported signatureFormat: " + format);
        };
    }

    private SignedEnvelopeProperty defaultEnvelopeProperty(String format) {
        return switch (format) {
            case CscConstants.FORMAT_PADES -> SignedEnvelopeProperty.ATTACHED;
            case CscConstants.FORMAT_XADES -> SignedEnvelopeProperty.ENVELOPED;
            case CscConstants.FORMAT_JADES -> SignedEnvelopeProperty.ATTACHED;
            default -> SignedEnvelopeProperty.DETACHED;  // CAdES default is detached
        };
    }

    private String determineSignAlgo(Credential credential, SignDocRequest request, boolean hasDocuments) {
        // If the first document entry specifies signAlgo, prefer that
        if (hasDocuments && !request.documents().isEmpty() && request.documents().get(0).signAlgo() != null) {
            return request.documents().get(0).signAlgo();
        }
        if (!hasDocuments && !request.documentDigests().isEmpty()
                && request.documentDigests().get(0).signAlgo() != null) {
            return request.documentDigests().get(0).signAlgo();
        }
        // Derive from credential key algorithm
        if ("RSA".equalsIgnoreCase(credential.getKeyAlgorithm())) {
            return CscConstants.OID_RSA_SHA256;
        } else if ("EC".equalsIgnoreCase(credential.getKeyAlgorithm())) {
            return CscConstants.OID_ECDSA_SHA256;
        }
        return CscConstants.OID_RSA_SHA256;
    }
}
