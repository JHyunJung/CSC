package com.csc.rssp.common.dto.info;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * CSC API V2.2 — POST /csc/v2/info response.
 * Field names must exactly match CSC V2.2 specification.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record InfoResponse(
        @JsonProperty("specs")
        String specs,

        @JsonProperty("name")
        String name,

        @JsonProperty("logo")
        String logo,

        @JsonProperty("region")
        String region,

        @JsonProperty("lang")
        String lang,

        @JsonProperty("description")
        String description,

        @JsonProperty("authType")
        List<String> authType,

        @JsonProperty("oauth2")
        String oauth2,

        @JsonProperty("oauth2Issuer")
        String oauth2Issuer,

        @JsonProperty("methods")
        List<String> methods,

        @JsonProperty("signAlgorithms")
        SignAlgorithms signAlgorithms,

        @JsonProperty("signature_formats")
        SignatureFormatsInfo signatureFormats,

        @JsonProperty("conformance_levels")
        List<String> conformanceLevels,

        @JsonProperty("documentTypes")
        List<String> documentTypes,

        @JsonProperty("hashAlgorithms")
        List<HashType> hashAlgorithms,

        @JsonProperty("asynchronousOperationMode")
        Boolean asynchronousOperationMode,

        @JsonProperty("validationInfo")
        Boolean validationInfo
) {

    /**
     * Signature algorithms supported by this RSSP.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SignAlgorithms(
            @JsonProperty("algos")
            List<String> algos,

            @JsonProperty("algoParams")
            List<String> algoParams
    ) {}

    /**
     * CSC V2.2 signature_formats structured object.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SignatureFormatsInfo(
            @JsonProperty("formats")
            List<String> formats,

            @JsonProperty("envelope_properties")
            List<String> envelopeProperties,

            @JsonProperty("allowMix")
            Boolean allowMix
    ) {}

    /**
     * CSC V2.2 hash algorithm type.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record HashType(
            @JsonProperty("hashAlgorithmOID")
            String hashAlgorithmOID,

            @JsonProperty("hashAlgorithmName")
            String hashAlgorithmName
    ) {}
}
