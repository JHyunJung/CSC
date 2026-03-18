package com.csc.rssp.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * AU-009 — auth/login response DTO.
 * CSC API V2.2 token response format.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record LoginResponse(
        @JsonProperty("access_token")
        String accessToken,

        @JsonProperty("token_type")
        String tokenType,

        @JsonProperty("expires_in")
        long expiresIn,

        @JsonProperty("refresh_token")
        String refreshToken,

        @JsonProperty("scope")
        String scope
) {
    public static LoginResponse of(String accessToken, String refreshToken, long expiresIn, String scope) {
        return new LoginResponse(accessToken, "Bearer", expiresIn, refreshToken, scope);
    }
}
