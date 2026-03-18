package com.csc.rssp.signatures.ades.jades;

import com.csc.rssp.common.constants.SignedEnvelopeProperty;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.hsm.KeyManagementService;
import com.csc.rssp.signatures.ades.AdesBaselineBuilder;
import com.csc.rssp.signatures.ades.AdesSignatureRequest;
import com.csc.rssp.signatures.ades.OidRegistry;
import com.csc.rssp.signatures.algorithm.SignAlgorithmMapper;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.Base64;

/**
 * SG-006 — JAdES baseline signature builder (ETSI TS 119 182-1).
 * Produces JWS JSON Serialization (ADES-H1, ADES-M1).
 *
 * The etsiU claims (sigT, x5ts) are placed in the unprotected header per ETSI TS 119 182-1.
 * The crit header is only included in the protected header when b64=false (detached mode).
 *
 * Output format:
 * {
 *   "payload": "...",
 *   "signatures": [{
 *     "protected": "...",
 *     "header": { "etsiU": [...] },
 *     "signature": "..."
 *   }]
 * }
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class JadesSignatureBuilder implements AdesBaselineBuilder {

    private static final Base64.Encoder BASE64URL_NO_PAD =
            Base64.getUrlEncoder().withoutPadding();

    private final KeyManagementService keyManagementService;
    private final ObjectMapper objectMapper;

    @Override
    public byte[] sign(AdesSignatureRequest request) {
        try {
            boolean detached = request.signedEnvelopeProperty() == SignedEnvelopeProperty.DETACHED;

            // Build JOSE protected header (without etsiU — that goes in unprotected header per ADES-H1)
            String joseAlg = SignAlgorithmMapper.toJoseAlg(request.signAlgorithm());
            String protectedHeaderJson = buildProtectedHeader(joseAlg, request, detached);
            String encodedProtectedHeader = BASE64URL_NO_PAD.encodeToString(
                    protectedHeaderJson.getBytes(StandardCharsets.UTF_8));

            // Build payload
            String encodedPayload;
            if (detached) {
                encodedPayload = "";
            } else {
                encodedPayload = BASE64URL_NO_PAD.encodeToString(request.documentBytes());
            }

            // Signing input = ASCII(encodedProtectedHeader.encodedPayload)
            String signingInput = encodedProtectedHeader + "." + encodedPayload;
            byte[] signingInputBytes = signingInput.getBytes(StandardCharsets.US_ASCII);

            // Sign
            byte[] signatureBytes = keyManagementService.sign(
                    request.credentialId(), signingInputBytes, request.signAlgorithm());
            String encodedSignature = BASE64URL_NO_PAD.encodeToString(signatureBytes);

            // Build unprotected header containing etsiU (ADES-M1)
            ObjectNode unprotectedHeader = buildUnprotectedHeader(request);

            // Assemble JWS JSON Serialization
            ObjectNode jwsJson = objectMapper.createObjectNode();
            jwsJson.put("payload", encodedPayload);

            ArrayNode signaturesArray = jwsJson.putArray("signatures");
            ObjectNode sigEntry = signaturesArray.addObject();
            sigEntry.put("protected", encodedProtectedHeader);
            sigEntry.set("header", unprotectedHeader);
            sigEntry.put("signature", encodedSignature);

            String result = objectMapper.writeValueAsString(jwsJson);
            byte[] resultBytes = result.getBytes(StandardCharsets.UTF_8);
            log.debug("JAdES signature generated: credentialId={}, size={} bytes",
                    request.credentialId(), resultBytes.length);
            return resultBytes;

        } catch (CscException e) {
            throw e;
        } catch (Exception e) {
            log.error("JAdES signing failed for credentialId={}", request.credentialId(), e);
            throw CscException.serverError("JAdES signing failed: " + e.getMessage());
        }
    }

    /**
     * Build the JOSE protected header.
     * Contains: alg, x5c, and (for detached mode) b64=false + crit=["b64"].
     * etsiU claims are NOT included here — they go in the unprotected header (ADES-H1).
     */
    private String buildProtectedHeader(String joseAlg,
                                        AdesSignatureRequest request,
                                        boolean detached) throws Exception {
        ObjectNode header = objectMapper.createObjectNode();
        header.put("alg", joseAlg);

        if (detached) {
            header.put("b64", false);
            ArrayNode crit = header.putArray("crit");
            crit.add("b64");
        }

        // x5c: certificate chain in Base64 (NOT base64url per JWK spec)
        ArrayNode x5c = header.putArray("x5c");
        x5c.add(Base64.getEncoder().encodeToString(request.signingCertificateDer()));
        for (byte[] chainCert : request.certificateChainDer()) {
            if (!Arrays.equals(chainCert, request.signingCertificateDer())) {
                x5c.add(Base64.getEncoder().encodeToString(chainCert));
            }
        }

        return objectMapper.writeValueAsString(header);
    }

    /**
     * Build the unprotected header containing etsiU claims (ADES-M1).
     * Contains: sigT (signing time) and x5ts (signing certificate digest).
     */
    private ObjectNode buildUnprotectedHeader(AdesSignatureRequest request) throws Exception {
        ObjectNode header = objectMapper.createObjectNode();
        ArrayNode etsiU = header.putArray("etsiU");

        // sigT — signing time (ISO 8601 UTC)
        String signingTime = DateTimeFormatter.ISO_INSTANT
                .format(Instant.now().atOffset(ZoneOffset.UTC));
        ObjectNode sigTNode = objectMapper.createObjectNode();
        sigTNode.put("sigT", signingTime);
        etsiU.add(sigTNode);

        // x5ts — signing certificate digest (SHA-256)
        byte[] certDigest = MessageDigest.getInstance("SHA-256")
                .digest(request.signingCertificateDer());
        ObjectNode sigX5tsNode = objectMapper.createObjectNode();
        ObjectNode sigX5tS = objectMapper.createObjectNode();
        ObjectNode digAlg = objectMapper.createObjectNode();
        digAlg.put("oid", OidRegistry.id_sha256.getId());
        sigX5tS.set("digAlg", digAlg);
        sigX5tS.put("digVal", BASE64URL_NO_PAD.encodeToString(certDigest));
        sigX5tsNode.set("x5ts", sigX5tS);
        etsiU.add(sigX5tsNode);

        return header;
    }
}
