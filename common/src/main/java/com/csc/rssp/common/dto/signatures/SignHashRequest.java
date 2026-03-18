package com.csc.rssp.common.dto.signatures;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import java.util.List;

/**
 * CSC API V2.2 — POST /csc/v2/signatures/signHash request body.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record SignHashRequest(
        @JsonProperty("credentialID")
        @NotBlank
        String credentialID,

        @JsonProperty("SAD")
        String SAD,

        @JsonProperty("hashes")
        @NotEmpty
        List<String> hashes,

        @JsonProperty("hashAlgorithmOID")
        String hashAlgorithmOID,

        @JsonProperty("signAlgo")
        @NotBlank
        String signAlgo,

        @JsonProperty("signAlgoParams")
        String signAlgoParams,

        @JsonProperty("operationMode")
        String operationMode,

        @JsonProperty("clientData")
        String clientData
) {}
