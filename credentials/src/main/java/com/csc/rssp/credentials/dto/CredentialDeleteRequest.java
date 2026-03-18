package com.csc.rssp.credentials.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;

/**
 * CSC V2.2 — POST /csc/v2/credentials/delete request body.
 * Uses credentialDeletionRequest wrapper per spec.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CredentialDeleteRequest(
        @JsonProperty("credentialDeletionRequest")
        @NotNull
        @Valid
        CredentialDeletionRequest credentialDeletionRequest,

        @JsonProperty("clientData")
        String clientData
) {

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CredentialDeletionRequest(
            @JsonProperty("credentialID")
            @NotNull
            String credentialID,

            @JsonProperty("revoke")
            Boolean revoke,

            @JsonProperty("revocationReason")
            Integer revocationReason
    ) {}
}
