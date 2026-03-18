package com.csc.rssp.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import jakarta.validation.constraints.NotBlank;

/**
 * AU-010 — auth/revoke request body DTO.
 * token is required; token_type_hint and clientData are optional.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record AuthRevokeRequest(
        @JsonProperty("token")
        @NotBlank
        String token,

        @JsonProperty("token_type_hint")
        String tokenTypeHint,

        @JsonProperty("clientData")
        String clientData
) {}
