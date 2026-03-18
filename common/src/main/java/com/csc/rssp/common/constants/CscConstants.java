package com.csc.rssp.common.constants;

import com.csc.rssp.common.dto.info.InfoResponse;

import java.util.List;

/**
 * CSC API V2.2 protocol constants.
 * OID values are from ETSI TS 119 312.
 */
public final class CscConstants {

    private CscConstants() {}

    // CSC spec version
    public static final String SPEC_VERSION = "2.2.0.0";

    // Base path (BE-005)
    public static final String BASE_PATH = "/csc/v2";

    // Signature algorithm OIDs (ETSI TS 119 312)
    public static final String OID_RSA_SHA256 = "1.2.840.113549.1.1.11";      // sha256WithRSAEncryption
    public static final String OID_RSA_SHA384 = "1.2.840.113549.1.1.12";      // sha384WithRSAEncryption
    public static final String OID_RSA_SHA512 = "1.2.840.113549.1.1.13";      // sha512WithRSAEncryption
    public static final String OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2";      // ecdsa-with-SHA256
    public static final String OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3";      // ecdsa-with-SHA384
    public static final String OID_RSASSA_PSS = "1.2.840.113549.1.1.10";      // id-RSASSA-PSS (algoParams)

    // Hash algorithm OIDs
    public static final String OID_SHA256 = "2.16.840.1.101.3.4.2.1";
    public static final String OID_SHA384 = "2.16.840.1.101.3.4.2.2";
    public static final String OID_SHA512 = "2.16.840.1.101.3.4.2.3";

    // Supported signature algorithms list
    public static final List<String> SUPPORTED_ALGOS = List.of(
            OID_RSA_SHA256,
            OID_RSA_SHA384,
            OID_RSA_SHA512,
            OID_ECDSA_SHA256,
            OID_ECDSA_SHA384
    );

    public static final List<String> SUPPORTED_ALGO_PARAMS = List.of(
            OID_RSASSA_PSS
    );

    // Supported hash types (CSC V2.2 INFO-C2)
    public static final List<InfoResponse.HashType> SUPPORTED_HASH_TYPES = List.of(
            new InfoResponse.HashType(OID_SHA256, "SHA-256"),
            new InfoResponse.HashType(OID_SHA384, "SHA-384"),
            new InfoResponse.HashType(OID_SHA512, "SHA-512")
    );

    // Signature formats
    public static final String FORMAT_CADES = "C";
    public static final String FORMAT_XADES = "X";
    public static final String FORMAT_PADES = "P";
    public static final String FORMAT_JADES = "J";

    public static final List<String> SIGNATURE_FORMATS = List.of(
            FORMAT_CADES, FORMAT_XADES, FORMAT_PADES, FORMAT_JADES
    );

    // Envelope properties (CSC V2.2)
    public static final List<String> ENVELOPE_PROPERTIES = List.of(
            "attached", "detached", "enveloped", "enveloping"
    );

    // Conformance levels
    public static final String CONFORMANCE_ADES_B_B = "AdES-B-B";
    public static final String CONFORMANCE_ADES_B_T = "AdES-B-T";

    public static final List<String> CONFORMANCE_LEVELS = List.of(
            CONFORMANCE_ADES_B_B, CONFORMANCE_ADES_B_T
    );

    // Document types (CSC V2.2: "sod" = signature over document, "sfd" = signature field document)
    public static final List<String> DOCUMENT_TYPES = List.of("sod", "sfd");

    // OAuth 2.0 scopes
    public static final String SCOPE_SERVICE = "service";
    public static final String SCOPE_CREDENTIAL = "credential";
    public static final String SCOPE_CREDENTIAL_CREATION = "credential-creation";
    public static final String SCOPE_CREDENTIAL_DELETION = "credential-deletion";

    // Auth types
    public static final String AUTH_TYPE_OAUTH2_CODE = "oauth2code";
    public static final String AUTH_TYPE_BASIC = "basic";

    // API methods supported by this RSSP
    public static final List<String> SUPPORTED_METHODS = List.of(
            "auth/login",
            "auth/revoke",
            "credentials/list",
            "credentials/info",
            "credentials/authorize",
            "credentials/sendOTP",
            "credentials/create",
            "credentials/delete",
            "signatures/signHash",
            "signatures/signDoc",
            "signatures/timestamp"
    );

    // Credential auth modes
    public static final String AUTH_MODE_EXPLICIT = "explicit";
    public static final String AUTH_MODE_IMPLICIT = "implicit";

    // Key status values
    public static final String KEY_STATUS_ENABLED = "enabled";
    public static final String KEY_STATUS_DISABLED = "disabled";

    // Cert status values
    public static final String CERT_STATUS_VALID = "valid";
    public static final String CERT_STATUS_EXPIRED = "expired";
    public static final String CERT_STATUS_REVOKED = "revoked";
    public static final String CERT_STATUS_SUSPENDED = "suspended";
}
