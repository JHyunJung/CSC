package com.csc.rssp.credentials.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;

/**
 * CSC V2.2 — POST /csc/v2/credentials/create request body.
 * Uses credentialCreationRequest wrapper per spec.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CredentialCreateRequest(
        @JsonProperty("credentialCreationRequest")
        @NotNull
        @Valid
        CredentialCreationRequest credentialCreationRequest,

        @JsonProperty("clientData")
        String clientData
) {

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CredentialCreationRequest(
            @JsonProperty("keyAlgo")
            String keyAlgo,

            @JsonProperty("keyLen")
            Integer keyLen,

            @JsonProperty("keyCurve")
            String keyCurve,

            @JsonProperty("description")
            String description,

            @JsonProperty("PIN")
            String PIN,

            @JsonProperty("lang")
            String lang,

            @JsonProperty("certificatePolicy")
            @NotNull
            CertificatePolicy certificatePolicy
    ) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CertificatePolicy(
            @JsonProperty("subjectDN")
            String subjectDN,

            @JsonProperty("validity")
            Integer validity,

            @JsonProperty("keyUsage")
            String keyUsage
    ) {}
}
