package com.csc.rssp.common.dto.credentials;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * CSC API V2.2 — POST /csc/v2/credentials/authorize response.
 * Returns the Signature Activation Data (SAD) token with expiry.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CredentialsAuthorizeResponse(
        @JsonProperty("SAD")
        String SAD,

        @JsonProperty("expiresIn")
        Integer expiresIn
) {}
