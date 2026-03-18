package com.csc.rssp.common.dto.signatures;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import jakarta.validation.constraints.NotBlank;
import java.util.List;
import java.util.Map;

/**
 * CSC API V2.2 — POST /csc/v2/signatures/signDoc request body.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record SignDocRequest(
        @JsonProperty("credentialID")
        String credentialID,

        @JsonProperty("SAD")
        String SAD,

        @JsonProperty("documents")
        List<DocumentEntry> documents,

        @JsonProperty("documentDigests")
        List<DocumentDigestEntry> documentDigests,

        @JsonProperty("signatureQualifier")
        String signatureQualifier,

        @JsonProperty("operationMode")
        String operationMode,

        @JsonProperty("validityPeriod")
        Integer validityPeriod,

        @JsonProperty("clientData")
        String clientData
) {

    /**
     * A single document entry in a signDoc request.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record DocumentEntry(
            @JsonProperty("document")
            String document,

            @JsonProperty("signature_format")
            String signatureFormat,

            @JsonProperty("conformance_level")
            String conformanceLevel,

            @JsonProperty("signAlgo")
            String signAlgo,

            @JsonProperty("signAlgoParams")
            String signAlgoParams,

            @JsonProperty("signed_envelope_property")
            String signedEnvelopeProperty,

            @JsonProperty("container")
            String container,

            @JsonProperty("documentType")
            String documentType,

            @JsonProperty("signed_props")
            Map<String, Object> signedProps
    ) {}

    /**
     * CSC V2.2 documentDigests entry — alternative to documents for pre-hashed content.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record DocumentDigestEntry(
            @JsonProperty("hashes")
            List<String> hashes,

            @JsonProperty("hashAlgorithmOID")
            String hashAlgorithmOID,

            @JsonProperty("signature_format")
            String signatureFormat,

            @JsonProperty("conformance_level")
            String conformanceLevel,

            @JsonProperty("signAlgo")
            String signAlgo,

            @JsonProperty("signAlgoParams")
            String signAlgoParams,

            @JsonProperty("signed_envelope_property")
            String signedEnvelopeProperty,

            @JsonProperty("documentType")
            String documentType,

            @JsonProperty("signed_props")
            Map<String, Object> signedProps
    ) {}
}
