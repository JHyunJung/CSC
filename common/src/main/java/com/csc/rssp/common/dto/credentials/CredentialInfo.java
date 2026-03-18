package com.csc.rssp.common.dto.credentials;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * CSC API V2.2 — CredentialInfo object returned in credentials/list and credentials/info.
 * Contains key, cert, auth, and metadata information per spec.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CredentialInfo(
        @JsonProperty("credentialID")
        String credentialID,

        @JsonProperty("description")
        String description,

        @JsonProperty("signatureQualifier")
        String signatureQualifier,

        @JsonProperty("key")
        KeyInfo key,

        @JsonProperty("cert")
        CertInfo cert,

        @JsonProperty("auth")
        AuthInfo auth,

        @JsonProperty("multisign")
        Integer multisign,

        @JsonProperty("lang")
        String lang,

        @JsonProperty("SCAL")
        String scal
) {

    /**
     * Key information for the credential.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record KeyInfo(
            @JsonProperty("status")
            String status,

            @JsonProperty("algo")
            List<String> algo,

            @JsonProperty("len")
            Integer len,

            @JsonProperty("curve")
            String curve
    ) {}

    /**
     * Certificate information for the credential.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CertInfo(
            @JsonProperty("status")
            String status,

            @JsonProperty("certificates")
            List<String> certificates,

            @JsonProperty("issuerDN")
            String issuerDN,

            @JsonProperty("serialNumber")
            String serialNumber,

            @JsonProperty("subjectDN")
            String subjectDN,

            @JsonProperty("validFrom")
            String validFrom,

            @JsonProperty("validTo")
            String validTo,

            @JsonProperty("qcStatements")
            QcStatements qcStatements,

            @JsonProperty("policy")
            List<String> policy
    ) {}

    /**
     * QC Statements from the certificate (CRED-H6).
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record QcStatements(
            @JsonProperty("qcCompliance")
            Boolean qcCompliance,

            @JsonProperty("qcSSCD")
            Boolean qcSSCD,

            @JsonProperty("qcType")
            List<String> qcType,

            @JsonProperty("qcRetentionPeriod")
            Integer qcRetentionPeriod,

            @JsonProperty("qcPDS")
            List<String> qcPDS
    ) {}

    /**
     * Authorization information for the credential.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record AuthInfo(
            @JsonProperty("mode")
            String mode,

            @JsonProperty("expression")
            String expression,

            @JsonProperty("objects")
            List<AuthObject> objects
    ) {
        @JsonInclude(JsonInclude.Include.NON_NULL)
        public record AuthObject(
                @JsonProperty("type")
                String type,

                @JsonProperty("id")
                String id,

                @JsonProperty("label")
                String label,

                @JsonProperty("description")
                String description,

                @JsonProperty("format")
                String format,

                @JsonProperty("generator")
                String generator
        ) {}
    }
}
