package com.csc.rssp.auth.customizer;

import com.csc.rssp.common.constants.CscConstants;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;

import java.util.Set;

/**
 * AU-003, AU-005 — CSC-specific JWT token customizer.
 *
 * Adds custom claims to JWT access tokens:
 * - For credential scope: adds credentialID claim
 * - For all tokens: adds CSC API version claim
 * - Adds scope-specific metadata
 *
 * The credentialID is stored in the OAuth2 authorization's additional parameters
 * by the authorize endpoint (passed via session/PAR).
 */
@Component
public class CscTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

    private static final Logger log = LoggerFactory.getLogger(CscTokenCustomizer.class);

    private static final String CLAIM_CREDENTIAL_ID = "credentialID";
    private static final String CLAIM_CSC_VERSION = "csc_version";
    private static final String CLAIM_SIGNATURE_QUALIFIER = "signatureQualifier";
    private static final String CLAIM_HASH_ALGORITHM_OID = "hashAlgorithmOID";
    private static final String CLAIM_AUTHORIZATION_DETAILS = "authorization_details";
    private static final String PARAM_CREDENTIAL_ID = "credentialID";
    private static final String PARAM_SIGNATURE_QUALIFIER = "signatureQualifier";
    private static final String PARAM_HASH_ALGORITHM_OID = "hashAlgorithmOID";
    private static final String PARAM_AUTHORIZATION_DETAILS = "authorization_details";

    @Override
    public void customize(JwtEncodingContext context) {
        Set<String> authorizedScopes = context.getAuthorizedScopes();

        // Add CSC API version to all tokens
        context.getClaims().claim(CLAIM_CSC_VERSION, CscConstants.SPEC_VERSION);

        // AU-003, AU-005: For credential scope, add credentialID and related claims
        if (authorizedScopes.contains(CscConstants.SCOPE_CREDENTIAL)) {
            addCredentialClaims(context);
        }
    }

    /**
     * Add credential-specific claims from the authorization request parameters.
     * These parameters are stored when the authorize endpoint processes CSC-specific params.
     */
    private void addCredentialClaims(JwtEncodingContext context) {
        // Retrieve CSC parameters stored in additional OAuth2 authorization parameters
        var authorization = context.getAuthorization();
        if (authorization == null) {
            return;
        }

        var authRequest = authorization.getAttribute(
                "org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest");

        if (authRequest instanceof org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest oAuth2Request) {
            var additionalParams = oAuth2Request.getAdditionalParameters();

            // credentialID — bound to this access token
            String credentialId = (String) additionalParams.get(PARAM_CREDENTIAL_ID);
            if (credentialId != null) {
                context.getClaims().claim(CLAIM_CREDENTIAL_ID, credentialId);
                log.debug("Added credentialID claim to token: {}", credentialId);
            }

            // signatureQualifier
            String signatureQualifier = (String) additionalParams.get(PARAM_SIGNATURE_QUALIFIER);
            if (signatureQualifier != null) {
                context.getClaims().claim(CLAIM_SIGNATURE_QUALIFIER, signatureQualifier);
            }

            // hashAlgorithmOID
            String hashAlgorithmOID = (String) additionalParams.get(PARAM_HASH_ALGORITHM_OID);
            if (hashAlgorithmOID != null) {
                context.getClaims().claim(CLAIM_HASH_ALGORITHM_OID, hashAlgorithmOID);
            }

            // AU-008: authorization_details (RAR)
            Object authDetails = additionalParams.get(PARAM_AUTHORIZATION_DETAILS);
            if (authDetails != null) {
                context.getClaims().claim(CLAIM_AUTHORIZATION_DETAILS, authDetails);
            }
        }
    }
}
