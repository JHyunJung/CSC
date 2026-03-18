package com.csc.rssp.common.dto.credentials;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import jakarta.validation.constraints.NotBlank;

/**
 * CSC API V2.2 — POST /csc/v2/credentials/sendOTP request body.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record SendOtpRequest(
        @JsonProperty("credentialID")
        @NotBlank
        String credentialID,

        @JsonProperty("clientData")
        String clientData
) {}
