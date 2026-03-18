package com.csc.rssp.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * AU-007 — PAR request parameters (bound from form POST body).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record PushedAuthorizeRequest(
        @JsonProperty("client_id")
        String clientId,

        @JsonProperty("client_secret")
        String clientSecret,

        @JsonProperty("response_type")
        String responseType,

        @JsonProperty("scope")
        String scope,

        @JsonProperty("redirect_uri")
        String redirectUri,

        @JsonProperty("state")
        String state,

        @JsonProperty("code_challenge")
        String codeChallenge,

        @JsonProperty("code_challenge_method")
        String codeChallengeMethod,

        // CSC-specific authorize params
        @JsonProperty("credentialID")
        String credentialID,

        @JsonProperty("signatureQualifier")
        String signatureQualifier,

        @JsonProperty("numSignatures")
        Integer numSignatures,

        @JsonProperty("hashes")
        String hashes,

        @JsonProperty("hashAlgorithmOID")
        String hashAlgorithmOID,

        @JsonProperty("description")
        String description,

        @JsonProperty("clientData")
        String clientData,

        @JsonProperty("authorization_details")
        String authorizationDetails
) {}
