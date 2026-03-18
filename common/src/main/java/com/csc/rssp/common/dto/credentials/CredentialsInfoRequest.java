package com.csc.rssp.common.dto.credentials;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import jakarta.validation.constraints.NotBlank;

/**
 * CSC API V2.2 — POST /csc/v2/credentials/info request body.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CredentialsInfoRequest(
        @JsonProperty("credentialID")
        @NotBlank
        String credentialID,

        @JsonProperty("certificates")
        String certificates,

        @JsonProperty("certInfo")
        Boolean certInfo,

        @JsonProperty("authInfo")
        Boolean authInfo,

        @JsonProperty("clientData")
        String clientData
) {}
