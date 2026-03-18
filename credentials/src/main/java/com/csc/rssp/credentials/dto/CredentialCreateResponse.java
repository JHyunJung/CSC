package com.csc.rssp.credentials.dto;

import com.csc.rssp.common.dto.credentials.CredentialInfo;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * CSC V2.2 — POST /csc/v2/credentials/create response.
 * Returns credentialID + full CredentialInfo per spec.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CredentialCreateResponse(
        @JsonProperty("credentialID")
        String credentialID,

        @JsonProperty("credentialInfo")
        CredentialInfo credentialInfo
) {}
