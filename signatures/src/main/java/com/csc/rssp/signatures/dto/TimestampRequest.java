package com.csc.rssp.signatures.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import jakarta.validation.constraints.NotBlank;

/**
 * SG-008 — Request body for POST /csc/v2/signatures/timestamp.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record TimestampRequest(
        @JsonProperty("hash")
        @NotBlank
        String hash,

        @JsonProperty("hashAlgo")
        @NotBlank
        String hashAlgo,

        @JsonProperty("nonce")
        String nonce,

        @JsonProperty("clientData")
        String clientData
) {}
