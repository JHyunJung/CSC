package com.csc.rssp.auth.customizer;

import com.csc.rssp.common.error.CscErrorResponse;
import com.csc.rssp.common.error.CscException;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.List;
import java.util.Map;

/**
 * AU-008 — Rich Authorization Requests (RAR, RFC 9396) processor.
 *
 * Validates the authorization_details JSON parameter:
 * [{"type":"credential","credentialID":"...","documentDigests":[...],"signatureQualifier":"...","hashAlgorithmOID":"..."}]
 *
 * The validated details are stored in session/PAR params for downstream token customization.
 */
@Component
public class AuthorizationDetailsProcessor {

    private static final Logger log = LoggerFactory.getLogger(AuthorizationDetailsProcessor.class);

    private static final String TYPE_CREDENTIAL = "credential";
    private static final String FIELD_TYPE = "type";
    private static final String FIELD_CREDENTIAL_ID = "credentialID";
    private static final String FIELD_DOCUMENT_DIGESTS = "documentDigests";
    private static final String FIELD_SIGNATURE_QUALIFIER = "signatureQualifier";
    private static final String FIELD_HASH_ALGORITHM_OID = "hashAlgorithmOID";

    private final ObjectMapper objectMapper;

    public AuthorizationDetailsProcessor(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    /**
     * Parse and validate authorization_details JSON string.
     *
     * @param authorizationDetailsJson raw JSON string from request parameter
     * @return parsed and validated list of authorization detail maps
     * @throws CscException if the structure is invalid
     */
    public List<Map<String, Object>> process(String authorizationDetailsJson) {
        if (!StringUtils.hasText(authorizationDetailsJson)) {
            return List.of();
        }

        List<Map<String, Object>> details;
        try {
            details = objectMapper.readValue(
                    authorizationDetailsJson,
                    new TypeReference<List<Map<String, Object>>>() {}
            );
        } catch (JsonProcessingException ex) {
            log.warn("Failed to parse authorization_details: {}", ex.getMessage());
            throw new CscException(
                    CscErrorResponse.INVALID_REQUEST,
                    "authorization_details is not valid JSON: " + ex.getMessage(),
                    HttpStatus.BAD_REQUEST
            );
        }

        // Validate each authorization detail object
        for (Map<String, Object> detail : details) {
            validateAuthorizationDetail(detail);
        }

        log.debug("Processed {} authorization_details entries", details.size());
        return details;
    }

    /**
     * Validate a single authorization detail object per CSC API V2.2 spec.
     */
    private void validateAuthorizationDetail(Map<String, Object> detail) {
        // type field is required
        Object type = detail.get(FIELD_TYPE);
        if (type == null) {
            throw new CscException(
                    CscErrorResponse.INVALID_REQUEST,
                    "authorization_details entry missing required 'type' field",
                    HttpStatus.BAD_REQUEST
            );
        }

        // Only "credential" type is supported in v1
        if (!TYPE_CREDENTIAL.equals(type.toString())) {
            throw new CscException(
                    CscErrorResponse.INVALID_REQUEST,
                    "Unsupported authorization_details type: " + type + ". Only 'credential' is supported",
                    HttpStatus.BAD_REQUEST
            );
        }

        // credentialID is required for credential type
        Object credentialId = detail.get(FIELD_CREDENTIAL_ID);
        if (credentialId == null || !StringUtils.hasText(credentialId.toString())) {
            throw new CscException(
                    CscErrorResponse.INVALID_REQUEST,
                    "authorization_details credential type requires 'credentialID' field",
                    HttpStatus.BAD_REQUEST
            );
        }

        // hashAlgorithmOID is required for credential type
        Object hashAlgorithmOID = detail.get(FIELD_HASH_ALGORITHM_OID);
        if (hashAlgorithmOID == null || !StringUtils.hasText(hashAlgorithmOID.toString())) {
            throw new CscException(
                    CscErrorResponse.INVALID_REQUEST,
                    "authorization_details credential type requires 'hashAlgorithmOID' field",
                    HttpStatus.BAD_REQUEST
            );
        }
    }

    /**
     * Extract credentialID from the first credential-type authorization detail.
     * Returns null if no credential detail is present.
     */
    public String extractCredentialId(List<Map<String, Object>> details) {
        return details.stream()
                .filter(d -> TYPE_CREDENTIAL.equals(d.get(FIELD_TYPE)))
                .map(d -> (String) d.get(FIELD_CREDENTIAL_ID))
                .findFirst()
                .orElse(null);
    }

    /**
     * Extract hashAlgorithmOID from the first credential-type authorization detail.
     */
    public String extractHashAlgorithmOid(List<Map<String, Object>> details) {
        return details.stream()
                .filter(d -> TYPE_CREDENTIAL.equals(d.get(FIELD_TYPE)))
                .map(d -> (String) d.get(FIELD_HASH_ALGORITHM_OID))
                .findFirst()
                .orElse(null);
    }
}
