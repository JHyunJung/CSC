package com.csc.rssp.auth.service;

import com.csc.rssp.auth.customizer.AuthorizationDetailsProcessor;
import com.csc.rssp.auth.dto.PushedAuthorizeRequest;
import com.csc.rssp.auth.dto.PushedAuthorizeResponse;
import com.csc.rssp.common.entity.ParRequest;
import com.csc.rssp.common.error.CscErrorResponse;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.ParRequestRepository;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * AU-007 — Pushed Authorization Request (PAR) service.
 *
 * Validates the PAR request, stores it in the database,
 * and returns a request_uri that expires in 60 seconds.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PushedAuthorizationService {

    private static final String REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:";
    private static final int PAR_EXPIRY_SECONDS = 60;

    private final ParRequestRepository parRequestRepository;
    private final ObjectMapper objectMapper;
    private final AuthorizationDetailsProcessor authorizationDetailsProcessor;

    /**
     * Process a PAR request.
     *
     * @param request    the PAR request parameters
     * @param clientId   client ID (from Basic auth header or request body)
     * @return PAR response with request_uri
     */
    @Transactional
    public PushedAuthorizeResponse push(PushedAuthorizeRequest request, String clientId) {
        // Validate required PKCE parameters
        if (!StringUtils.hasText(request.codeChallenge())) {
            throw new CscException(
                    CscErrorResponse.INVALID_REQUEST,
                    "code_challenge is required for PAR (PKCE mandatory)",
                    HttpStatus.BAD_REQUEST
            );
        }

        if ("plain".equalsIgnoreCase(request.codeChallengeMethod())) {
            throw new CscException(
                    CscErrorResponse.INVALID_REQUEST,
                    "code_challenge_method 'plain' is not allowed; use S256",
                    HttpStatus.BAD_REQUEST
            );
        }

        // Validate response_type
        if (!"code".equals(request.responseType())) {
            throw new CscException(
                    CscErrorResponse.INVALID_REQUEST,
                    "response_type must be 'code'",
                    HttpStatus.BAD_REQUEST
            );
        }

        // AU-008: Validate authorization_details (RAR) if present
        if (StringUtils.hasText(request.authorizationDetails())) {
            authorizationDetailsProcessor.process(request.authorizationDetails());
        }

        // Build parameters map (all non-null params)
        Map<String, Object> params = buildParamsMap(request);

        // Serialize to JSON
        String paramsJson;
        try {
            paramsJson = objectMapper.writeValueAsString(params);
        } catch (JsonProcessingException ex) {
            throw new CscException(
                    CscErrorResponse.SERVER_ERROR,
                    "Failed to serialize PAR parameters",
                    HttpStatus.INTERNAL_SERVER_ERROR,
                    ex
            );
        }

        // Generate unique request_uri
        String requestUri = REQUEST_URI_PREFIX + UUID.randomUUID();

        // Persist PAR request
        ParRequest parRequest = new ParRequest();
        parRequest.setRequestUri(requestUri);
        parRequest.setClientId(clientId);
        parRequest.setParamsJson(paramsJson);
        parRequest.setExpiresAt(LocalDateTime.now().plusSeconds(PAR_EXPIRY_SECONDS));
        parRequestRepository.save(parRequest);

        log.debug("PAR stored: requestUri={}, clientId={}", requestUri, clientId);
        return PushedAuthorizeResponse.of(requestUri);
    }

    /**
     * Retrieve and validate a PAR request by request_uri.
     * Marks the request as used (single-use).
     *
     * @param requestUri the request_uri from the authorization request
     * @return the stored parameters map
     */
    @Transactional
    public Map<String, Object> retrieve(String requestUri) {
        ParRequest parRequest = parRequestRepository.findByRequestUri(requestUri)
                .orElseThrow(() -> new CscException(
                        CscErrorResponse.INVALID_REQUEST,
                        "request_uri not found or already used",
                        HttpStatus.BAD_REQUEST
                ));

        if (parRequest.isUsed()) {
            log.warn("PAR request_uri already used: {}", requestUri);
            throw new CscException(
                    CscErrorResponse.INVALID_REQUEST,
                    "request_uri has already been used",
                    HttpStatus.BAD_REQUEST
            );
        }

        if (parRequest.isExpired()) {
            log.warn("PAR request_uri expired: {}", requestUri);
            throw new CscException(
                    CscErrorResponse.INVALID_REQUEST,
                    "request_uri has expired",
                    HttpStatus.BAD_REQUEST
            );
        }

        // Mark as used (single-use)
        parRequest.setUsed(true);
        parRequestRepository.save(parRequest);
        log.debug("PAR retrieved and consumed: requestUri={}", requestUri);

        try {
            return objectMapper.readValue(
                    parRequest.getParamsJson(),
                    new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {}
            );
        } catch (JsonProcessingException ex) {
            throw new CscException(
                    CscErrorResponse.SERVER_ERROR,
                    "Failed to deserialize PAR parameters",
                    HttpStatus.INTERNAL_SERVER_ERROR,
                    ex
            );
        }
    }

    /**
     * Build parameters map from the PAR request (exclude null/empty values).
     */
    private Map<String, Object> buildParamsMap(PushedAuthorizeRequest request) {
        Map<String, Object> params = new LinkedHashMap<>();
        putIfPresent(params, "response_type", request.responseType());
        putIfPresent(params, "scope", request.scope());
        putIfPresent(params, "redirect_uri", request.redirectUri());
        putIfPresent(params, "state", request.state());
        putIfPresent(params, "code_challenge", request.codeChallenge());
        putIfPresent(params, "code_challenge_method", request.codeChallengeMethod());
        // CSC-specific params
        putIfPresent(params, "credentialID", request.credentialID());
        putIfPresent(params, "signatureQualifier", request.signatureQualifier());
        if (request.numSignatures() != null) {
            params.put("numSignatures", request.numSignatures());
        }
        putIfPresent(params, "hashes", request.hashes());
        putIfPresent(params, "hashAlgorithmOID", request.hashAlgorithmOID());
        putIfPresent(params, "description", request.description());
        putIfPresent(params, "clientData", request.clientData());
        putIfPresent(params, "authorization_details", request.authorizationDetails());
        return params;
    }

    private void putIfPresent(Map<String, Object> map, String key, String value) {
        if (StringUtils.hasText(value)) {
            map.put(key, value);
        }
    }
}
