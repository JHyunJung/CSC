package com.csc.rssp.signatures.algorithm;

import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.error.CscException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.*;

/**
 * QA-004 — SignAlgorithmMapper unit tests.
 * Verifies all OID→JCA, JCA→JOSE, and OID→digest-name mappings.
 */
@DisplayName("SignAlgorithmMapper Tests")
class SignAlgorithmMapperTest {

    // ---- toJcaAlgorithm: OID → JCA ----

    @ParameterizedTest(name = "OID {0} maps to JCA {1}")
    @CsvSource({
        "1.2.840.113549.1.1.11, SHA256withRSA",
        "1.2.840.113549.1.1.12, SHA384withRSA",
        "1.2.840.113549.1.1.13, SHA512withRSA",
        "1.2.840.10045.4.3.2,  SHA256withECDSA",
        "1.2.840.10045.4.3.3,  SHA384withECDSA",
        "1.2.840.113549.1.1.10, SHA256withRSAandMGF1"
    })
    @DisplayName("toJcaAlgorithm maps known OIDs correctly")
    void toJcaAlgorithm_knownOid_mapsCorrectly(String oid, String expectedJca) {
        assertThat(SignAlgorithmMapper.toJcaAlgorithm(oid.trim())).isEqualTo(expectedJca.trim());
    }

    @ParameterizedTest(name = "Unsupported OID {0} throws CscException")
    @ValueSource(strings = {"9.9.9.9", "0.0.0.0", "", "not-an-oid", "1.2.840.113549.1.1.999"})
    @DisplayName("toJcaAlgorithm throws CscException for unsupported OID")
    void toJcaAlgorithm_unsupportedOid_throwsCscException(String oid) {
        assertThatThrownBy(() -> SignAlgorithmMapper.toJcaAlgorithm(oid))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");
    }

    @Test
    @DisplayName("toJcaAlgorithm uses CscConstants OID values")
    void toJcaAlgorithm_usesConstantOids() {
        assertThat(SignAlgorithmMapper.toJcaAlgorithm(CscConstants.OID_RSA_SHA256))
                .isEqualTo("SHA256withRSA");
        assertThat(SignAlgorithmMapper.toJcaAlgorithm(CscConstants.OID_RSA_SHA384))
                .isEqualTo("SHA384withRSA");
        assertThat(SignAlgorithmMapper.toJcaAlgorithm(CscConstants.OID_RSA_SHA512))
                .isEqualTo("SHA512withRSA");
        assertThat(SignAlgorithmMapper.toJcaAlgorithm(CscConstants.OID_ECDSA_SHA256))
                .isEqualTo("SHA256withECDSA");
        assertThat(SignAlgorithmMapper.toJcaAlgorithm(CscConstants.OID_ECDSA_SHA384))
                .isEqualTo("SHA384withECDSA");
        assertThat(SignAlgorithmMapper.toJcaAlgorithm(CscConstants.OID_RSASSA_PSS))
                .isEqualTo("SHA256withRSAandMGF1");
    }

    // ---- toJoseAlg: JCA → JOSE ----

    @ParameterizedTest(name = "JCA {0} maps to JOSE {1}")
    @CsvSource({
        "SHA256withRSA,        RS256",
        "SHA384withRSA,        RS384",
        "SHA512withRSA,        RS512",
        "SHA256withECDSA,      ES256",
        "SHA384withECDSA,      ES384",
        "SHA256withRSAandMGF1, PS256"
    })
    @DisplayName("toJoseAlg maps known JCA algorithm names correctly")
    void toJoseAlg_knownJca_mapsCorrectly(String jca, String expectedJose) {
        assertThat(SignAlgorithmMapper.toJoseAlg(jca.trim())).isEqualTo(expectedJose.trim());
    }

    @ParameterizedTest(name = "Unsupported JCA {0} throws CscException")
    @ValueSource(strings = {"MD5withRSA", "SHA1withRSA", "unknown", ""})
    @DisplayName("toJoseAlg throws CscException for unsupported JCA algorithm")
    void toJoseAlg_unsupportedJca_throwsCscException(String jca) {
        assertThatThrownBy(() -> SignAlgorithmMapper.toJoseAlg(jca))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");
    }

    // ---- toJcaDigestName: hash OID → JCA digest name ----

    @ParameterizedTest(name = "Hash OID {0} maps to digest {1}")
    @CsvSource({
        "2.16.840.1.101.3.4.2.1, SHA-256",
        "2.16.840.1.101.3.4.2.2, SHA-384",
        "2.16.840.1.101.3.4.2.3, SHA-512"
    })
    @DisplayName("toJcaDigestName maps known hash OIDs correctly")
    void toJcaDigestName_knownOid_mapsCorrectly(String oid, String expectedDigest) {
        assertThat(SignAlgorithmMapper.toJcaDigestName(oid)).isEqualTo(expectedDigest);
    }

    @ParameterizedTest(name = "Unsupported hash OID {0} throws CscException")
    @ValueSource(strings = {"1.3.14.3.2.26", "9.9.9.9", "2.16.840.1.101.3.4.2.99"})
    @DisplayName("toJcaDigestName throws CscException for unsupported hash OID")
    void toJcaDigestName_unsupportedOid_throwsCscException(String oid) {
        assertThatThrownBy(() -> SignAlgorithmMapper.toJcaDigestName(oid))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");
    }

    @Test
    @DisplayName("toJcaDigestName uses CscConstants hash OID values")
    void toJcaDigestName_usesConstantHashOids() {
        assertThat(SignAlgorithmMapper.toJcaDigestName(CscConstants.OID_SHA256)).isEqualTo("SHA-256");
        assertThat(SignAlgorithmMapper.toJcaDigestName(CscConstants.OID_SHA384)).isEqualTo("SHA-384");
        assertThat(SignAlgorithmMapper.toJcaDigestName(CscConstants.OID_SHA512)).isEqualTo("SHA-512");
    }

    // ---- isSupported ----

    @Test
    @DisplayName("isSupported returns true for all supported signature OIDs")
    void isSupported_knownOids_returnsTrue() {
        assertThat(SignAlgorithmMapper.isSupported(CscConstants.OID_RSA_SHA256)).isTrue();
        assertThat(SignAlgorithmMapper.isSupported(CscConstants.OID_RSA_SHA384)).isTrue();
        assertThat(SignAlgorithmMapper.isSupported(CscConstants.OID_RSA_SHA512)).isTrue();
        assertThat(SignAlgorithmMapper.isSupported(CscConstants.OID_ECDSA_SHA256)).isTrue();
        assertThat(SignAlgorithmMapper.isSupported(CscConstants.OID_ECDSA_SHA384)).isTrue();
        assertThat(SignAlgorithmMapper.isSupported(CscConstants.OID_RSASSA_PSS)).isTrue();
    }

    @Test
    @DisplayName("isSupported returns false for unknown OID")
    void isSupported_unknownOid_returnsFalse() {
        assertThat(SignAlgorithmMapper.isSupported("9.9.9.9")).isFalse();
        assertThat(SignAlgorithmMapper.isSupported("")).isFalse();
        assertThat(SignAlgorithmMapper.isSupported("not-an-oid")).isFalse();
    }

    // ---- isHashSupported ----

    @Test
    @DisplayName("isHashSupported returns true for SHA-256/384/512 OIDs")
    void isHashSupported_knownHashOids_returnsTrue() {
        assertThat(SignAlgorithmMapper.isHashSupported(CscConstants.OID_SHA256)).isTrue();
        assertThat(SignAlgorithmMapper.isHashSupported(CscConstants.OID_SHA384)).isTrue();
        assertThat(SignAlgorithmMapper.isHashSupported(CscConstants.OID_SHA512)).isTrue();
    }

    @Test
    @DisplayName("isHashSupported returns false for SHA-1 and unknown OIDs")
    void isHashSupported_unknownHashOid_returnsFalse() {
        assertThat(SignAlgorithmMapper.isHashSupported("1.3.14.3.2.26")).isFalse(); // SHA-1
        assertThat(SignAlgorithmMapper.isHashSupported("9.9.9.9")).isFalse();
    }

    // ---- Round-trip consistency ----

    @Test
    @DisplayName("OID→JCA→JOSE round-trip produces consistent results")
    void roundTrip_oidToJcaToJose_isConsistent() {
        String jca = SignAlgorithmMapper.toJcaAlgorithm(CscConstants.OID_RSA_SHA256);
        String jose = SignAlgorithmMapper.toJoseAlg(jca);
        assertThat(jose).isEqualTo("RS256");

        String jca2 = SignAlgorithmMapper.toJcaAlgorithm(CscConstants.OID_ECDSA_SHA256);
        String jose2 = SignAlgorithmMapper.toJoseAlg(jca2);
        assertThat(jose2).isEqualTo("ES256");
    }
}
