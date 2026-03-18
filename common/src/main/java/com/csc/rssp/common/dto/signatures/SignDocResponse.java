package com.csc.rssp.common.dto.signatures;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * CSC API V2.2 — POST /csc/v2/signatures/signDoc response.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record SignDocResponse(
        @JsonProperty("DocumentWithSignature")
        List<String> documentWithSignature,

        @JsonProperty("signatureObject")
        List<String> signatureObject,

        @JsonProperty("responseID")
        String responseID,

        @JsonProperty("validationInfo")
        ValidationInfo validationInfo
) {

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ValidationInfo(
            @JsonProperty("ocsp")
            List<String> ocsp,

            @JsonProperty("crl")
            List<String> crl,

            @JsonProperty("certificates")
            List<String> certificates
    ) {}
}
