package com.csc.rssp.common.dto.credentials;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import jakarta.validation.constraints.NotBlank;
import java.util.List;

/**
 * CSC API V2.2 — POST /csc/v2/credentials/authorize request body.
 * Uses authData array instead of flat PIN/OTP fields per V2.2 spec.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CredentialsAuthorizeRequest(
        @JsonProperty("credentialID")
        @NotBlank
        String credentialID,

        @JsonProperty("numSignatures")
        Integer numSignatures,

        @JsonProperty("hashes")
        List<String> hashes,

        @JsonProperty("hashAlgorithmOID")
        String hashAlgorithmOID,

        @JsonProperty("authData")
        List<AuthDataEntry> authData,

        @JsonProperty("description")
        String description,

        @JsonProperty("clientData")
        String clientData
) {

    /**
     * CSC V2.2 authData entry — replaces flat PIN/OTP fields.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record AuthDataEntry(
            @JsonProperty("id")
            String id,

            @JsonProperty("value")
            String value
    ) {}

    /**
     * Extract PIN from authData entries.
     */
    public String extractPin() {
        if (authData == null) return null;
        return authData.stream()
                .filter(e -> "PIN".equalsIgnoreCase(e.id()))
                .map(AuthDataEntry::value)
                .findFirst()
                .orElse(null);
    }

    /**
     * Extract OTP from authData entries.
     */
    public String extractOtp() {
        if (authData == null) return null;
        return authData.stream()
                .filter(e -> "OTP".equalsIgnoreCase(e.id()))
                .map(AuthDataEntry::value)
                .findFirst()
                .orElse(null);
    }
}
