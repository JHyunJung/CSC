package com.csc.rssp.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * AU-009 — auth/login request body DTO.
 * Carries optional rememberMe flag, refresh_token for token refresh flow, and clientData.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record AuthLoginRequest(
        @JsonProperty("rememberMe")
        Boolean rememberMe,

        @JsonProperty("refresh_token")
        String refreshToken,

        @JsonProperty("clientData")
        String clientData
) {}
