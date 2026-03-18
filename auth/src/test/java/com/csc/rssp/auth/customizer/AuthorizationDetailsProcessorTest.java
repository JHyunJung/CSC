package com.csc.rssp.auth.customizer;

import com.csc.rssp.common.error.CscException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * AU-008 — RAR (Rich Authorization Requests) processor tests.
 * Validates authorization_details JSON parsing and validation per RFC 9396 and CSC API V2.2.
 */
class AuthorizationDetailsProcessorTest {

    private AuthorizationDetailsProcessor processor;

    @BeforeEach
    void setUp() {
        processor = new AuthorizationDetailsProcessor(new ObjectMapper());
    }

    @Test
    @DisplayName("AU-008: Valid credential authorization_details is parsed correctly")
    void shouldParseValidAuthorizationDetails() {
        String json = """
                [{"type":"credential","credentialID":"cred-123","hashAlgorithmOID":"2.16.840.1.101.3.4.2.1"}]
                """;
        List<Map<String, Object>> result = processor.process(json);
        assertEquals(1, result.size());
        assertEquals("credential", result.get(0).get("type"));
        assertEquals("cred-123", result.get(0).get("credentialID"));
        assertEquals("2.16.840.1.101.3.4.2.1", result.get(0).get("hashAlgorithmOID"));
    }

    @Test
    @DisplayName("AU-008: Multiple authorization_details entries are parsed")
    void shouldParseMultipleEntries() {
        String json = """
                [
                  {"type":"credential","credentialID":"cred-1","hashAlgorithmOID":"2.16.840.1.101.3.4.2.1"},
                  {"type":"credential","credentialID":"cred-2","hashAlgorithmOID":"2.16.840.1.101.3.4.2.1"}
                ]
                """;
        List<Map<String, Object>> result = processor.process(json);
        assertEquals(2, result.size());
    }

    @Test
    @DisplayName("AU-008: Full credential detail with documentDigests and signatureQualifier")
    void shouldParseFullCredentialDetail() {
        String json = """
                [{
                  "type":"credential",
                  "credentialID":"cred-123",
                  "documentDigests":[{"hash":"abc123","label":"contract.pdf"}],
                  "signatureQualifier":"eu_eidas_qes",
                  "hashAlgorithmOID":"2.16.840.1.101.3.4.2.1"
                }]
                """;
        List<Map<String, Object>> result = processor.process(json);
        assertEquals(1, result.size());
        assertNotNull(result.get(0).get("documentDigests"));
        assertEquals("eu_eidas_qes", result.get(0).get("signatureQualifier"));
    }

    @Test
    @DisplayName("AU-008: Empty/null authorization_details returns empty list")
    void shouldReturnEmptyListForNullInput() {
        assertEquals(0, processor.process(null).size());
        assertEquals(0, processor.process("").size());
        assertEquals(0, processor.process("  ").size());
    }

    @Test
    @DisplayName("AU-008: Invalid JSON throws CscException")
    void shouldRejectInvalidJson() {
        CscException ex = assertThrows(CscException.class,
                () -> processor.process("not-valid-json"));
        assertEquals("invalid_request", ex.getErrorCode());
    }

    @Test
    @DisplayName("AU-008: Missing 'type' field throws CscException")
    void shouldRejectMissingType() {
        String json = """
                [{"credentialID":"cred-123","hashAlgorithmOID":"2.16.840.1.101.3.4.2.1"}]
                """;
        CscException ex = assertThrows(CscException.class,
                () -> processor.process(json));
        assertEquals("invalid_request", ex.getErrorCode());
        assertTrue(ex.getMessage().contains("type"));
    }

    @Test
    @DisplayName("AU-008: Unsupported type throws CscException")
    void shouldRejectUnsupportedType() {
        String json = """
                [{"type":"payment","amount":"100"}]
                """;
        CscException ex = assertThrows(CscException.class,
                () -> processor.process(json));
        assertEquals("invalid_request", ex.getErrorCode());
        assertTrue(ex.getMessage().contains("credential"));
    }

    @Test
    @DisplayName("AU-008: Missing credentialID throws CscException")
    void shouldRejectMissingCredentialId() {
        String json = """
                [{"type":"credential","hashAlgorithmOID":"2.16.840.1.101.3.4.2.1"}]
                """;
        CscException ex = assertThrows(CscException.class,
                () -> processor.process(json));
        assertEquals("invalid_request", ex.getErrorCode());
        assertTrue(ex.getMessage().contains("credentialID"));
    }

    @Test
    @DisplayName("AU-008: Missing hashAlgorithmOID throws CscException")
    void shouldRejectMissingHashAlgorithmOid() {
        String json = """
                [{"type":"credential","credentialID":"cred-123"}]
                """;
        CscException ex = assertThrows(CscException.class,
                () -> processor.process(json));
        assertEquals("invalid_request", ex.getErrorCode());
        assertTrue(ex.getMessage().contains("hashAlgorithmOID"));
    }

    @Test
    @DisplayName("AU-008: extractCredentialId returns first credentialID")
    void shouldExtractCredentialId() {
        String json = """
                [
                  {"type":"credential","credentialID":"first","hashAlgorithmOID":"2.16.840.1.101.3.4.2.1"},
                  {"type":"credential","credentialID":"second","hashAlgorithmOID":"2.16.840.1.101.3.4.2.1"}
                ]
                """;
        List<Map<String, Object>> details = processor.process(json);
        assertEquals("first", processor.extractCredentialId(details));
    }

    @Test
    @DisplayName("AU-008: extractCredentialId returns null for empty list")
    void shouldReturnNullForEmptyDetails() {
        assertNull(processor.extractCredentialId(List.of()));
    }

    @Test
    @DisplayName("AU-008: extractHashAlgorithmOid returns first OID")
    void shouldExtractHashAlgorithmOid() {
        String json = """
                [{"type":"credential","credentialID":"c1","hashAlgorithmOID":"2.16.840.1.101.3.4.2.1"}]
                """;
        List<Map<String, Object>> details = processor.process(json);
        assertEquals("2.16.840.1.101.3.4.2.1", processor.extractHashAlgorithmOid(details));
    }
}
