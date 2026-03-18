package com.csc.rssp.signatures.algorithm;

import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.error.CscException;

import java.util.Map;

/**
 * SG-002 — Maps signature algorithm OIDs (ETSI TS 119 312) to JCA algorithm names.
 * Also maps hash algorithm OIDs to JCA digest names.
 */
public final class SignAlgorithmMapper {

    private SignAlgorithmMapper() {}

    // OID → JCA algorithm name
    private static final Map<String, String> OID_TO_JCA = Map.of(
            CscConstants.OID_RSA_SHA256,  "SHA256withRSA",
            CscConstants.OID_RSA_SHA384,  "SHA384withRSA",
            CscConstants.OID_RSA_SHA512,  "SHA512withRSA",
            CscConstants.OID_ECDSA_SHA256, "SHA256withECDSA",
            CscConstants.OID_ECDSA_SHA384, "SHA384withECDSA",
            CscConstants.OID_RSASSA_PSS,   "SHA256withRSAandMGF1"
    );

    // JCA algorithm name → JOSE alg value
    private static final Map<String, String> JCA_TO_JOSE = Map.of(
            "SHA256withRSA",         "RS256",
            "SHA384withRSA",         "RS384",
            "SHA512withRSA",         "RS512",
            "SHA256withECDSA",       "ES256",
            "SHA384withECDSA",       "ES384",
            "SHA256withRSAandMGF1",  "PS256"
    );

    // Hash OID → JCA digest name
    private static final Map<String, String> HASH_OID_TO_JCA = Map.of(
            CscConstants.OID_SHA256, "SHA-256",
            CscConstants.OID_SHA384, "SHA-384",
            CscConstants.OID_SHA512, "SHA-512"
    );

    /**
     * Convert a signature algorithm OID to a JCA algorithm name.
     *
     * @param oid the algorithm OID string
     * @return JCA algorithm name (e.g. "SHA256withRSA")
     * @throws CscException if the OID is not supported
     */
    public static String toJcaAlgorithm(String oid) {
        String jca = OID_TO_JCA.get(oid);
        if (jca == null) {
            throw CscException.invalidRequest("Unsupported signAlgo OID: " + oid);
        }
        return jca;
    }

    /**
     * Convert a JCA algorithm name to a JOSE alg header value.
     *
     * @param jcaAlgorithm the JCA algorithm name
     * @return JOSE alg value (e.g. "RS256")
     */
    public static String toJoseAlg(String jcaAlgorithm) {
        String jose = JCA_TO_JOSE.get(jcaAlgorithm);
        if (jose == null) {
            throw CscException.invalidRequest("Unsupported JCA algorithm for JOSE mapping: " + jcaAlgorithm);
        }
        return jose;
    }

    /**
     * Convert a hash algorithm OID to a JCA digest name.
     *
     * @param oid the hash algorithm OID
     * @return JCA digest name (e.g. "SHA-256")
     * @throws CscException if the OID is not supported
     */
    public static String toJcaDigestName(String oid) {
        String name = HASH_OID_TO_JCA.get(oid);
        if (name == null) {
            throw CscException.invalidRequest("Unsupported hashAlgorithmOID: " + oid);
        }
        return name;
    }

    /**
     * Check whether a signature algorithm OID is supported.
     */
    public static boolean isSupported(String oid) {
        return OID_TO_JCA.containsKey(oid);
    }

    /**
     * Check whether a hash algorithm OID is supported.
     */
    public static boolean isHashSupported(String oid) {
        return HASH_OID_TO_JCA.containsKey(oid);
    }
}
