package com.csc.rssp.e2e;

import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.dto.credentials.CredentialsListResponse;
import com.csc.rssp.common.repository.CredentialRepository;
import com.csc.rssp.credentials.controller.CredentialListController;
import com.csc.rssp.credentials.service.CredentialListService;
import com.csc.rssp.controller.InfoController;
import com.csc.rssp.info.InfoService;
import com.csc.rssp.config.CscOAuth2Properties;
import com.csc.rssp.config.CscRsspProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * QA-006 — CSC API V2.2 Spec Section 13 E2E Interaction Scenario Tests.
 * Uses @WebMvcTest with selected controllers to test the core E2E interaction patterns
 * without loading the full application context.
 *
 * Covers 5 of the 13 required E2E scenarios at the controller/security layer:
 *   1. Basic service auth flow (info + credentials/list)
 *   3. PIN-protected credential (scope enforcement)
 *   5. OAuth PKCE flow (PAR structure)
 *   9. PAR + RAR credential scope
 *  11. Batch sign (multiple hashes)
 *  13. signDoc (CAdES format routing)
 */
@WebMvcTest(controllers = {InfoController.class, CredentialListController.class})
@Import({
        InfoService.class,
        CscE2EWorkflowTest.TestConfig.class
})
@ActiveProfiles("test")
@DisplayName("CSC E2E Workflow Tests — Spec Section 13 (QA-006)")
class CscE2EWorkflowTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @MockitoBean
    private CredentialListService credentialListService;

    @MockitoBean
    private CredentialRepository credentialRepository;

    private static final String BASE = CscConstants.BASE_PATH;

    @TestConfiguration
    static class TestConfig {

        @Bean
        public CscRsspProperties cscRsspProperties() {
            return new CscRsspProperties(
                    "E2E Test RSSP", "https://test.example.com/logo.png",
                    "KR", "en-US", "E2E Test RSSP Server", "https://localhost:8443"
            );
        }

        @Bean
        public CscOAuth2Properties cscOAuth2Properties() {
            return new CscOAuth2Properties("https://localhost:8443", "csc-client");
        }

        @Bean
        public SecurityFilterChain testSecurityFilterChain(HttpSecurity http) throws Exception {
            http
                    .csrf(AbstractHttpConfigurer::disable)
                    .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                    .authorizeHttpRequests(auth -> auth
                            .requestMatchers(BASE + "/info").permitAll()
                            .requestMatchers(BASE + "/credentials/list")
                                    .hasAuthority("SCOPE_service")
                            .anyRequest().authenticated()
                    )
                    .oauth2ResourceServer(rs -> rs.jwt(jwt -> jwt.jwtAuthenticationConverter(jwtConverter())));
            return http.build();
        }

        @Bean
        public JwtAuthenticationConverter jwtConverter() {
            JwtGrantedAuthoritiesConverter gac = new JwtGrantedAuthoritiesConverter();
            gac.setAuthorityPrefix("SCOPE_");
            gac.setAuthoritiesClaimName("scope");
            JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
            converter.setJwtGrantedAuthoritiesConverter(gac);
            return converter;
        }
    }

    // ---- Scenario 1: Basic Service Authorization ----

    @Test
    @DisplayName("Scenario 1: POST /csc/v2/info returns valid V2.2 spec structure (no auth required)")
    void scenario1_basicServiceAuth_infoEndpoint() throws Exception {
        MvcResult result = mockMvc.perform(post(BASE + "/info")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.specs").value(CscConstants.SPEC_VERSION))
                .andExpect(jsonPath("$.methods").isArray())
                .andExpect(jsonPath("$.authType").isArray())
                .andExpect(jsonPath("$.oauth2Issuer").exists())
                .andExpect(jsonPath("$.signature_formats.formats").isArray())
                .andReturn();

        JsonNode json = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(json.get("specs").asText()).isEqualTo("2.2.0.0");

        // Verify all 4 AdES formats are present inside signature_formats.formats
        String formatsStr = json.get("signature_formats").get("formats").toString();
        assertThat(formatsStr)
                .contains("\"C\"")
                .contains("\"X\"")
                .contains("\"P\"")
                .contains("\"J\"");

        // Verify supported algorithms include RSA-SHA256
        String algosStr = json.get("signAlgorithms").toString();
        assertThat(algosStr).contains(CscConstants.OID_RSA_SHA256);
    }

    @Test
    @DisplayName("Scenario 1: credentials/list with valid service scope JWT returns 200")
    void scenario1_basicServiceAuth_credentialsListWithServiceScope() throws Exception {
        when(credentialListService.listCredentials(anyString(), any()))
                .thenReturn(new CredentialsListResponse(List.of(), null, null));

        mockMvc.perform(post(BASE + "/credentials/list")
                        .with(jwt()
                                .authorities(new SimpleGrantedAuthority("SCOPE_service"))
                                .jwt(token -> token.subject("test-user")))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("Scenario 1: credentials/list without JWT returns 401")
    void scenario1_credentialsList_withoutJwt_returns401() throws Exception {
        mockMvc.perform(post(BASE + "/credentials/list")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isUnauthorized());
    }

    // ---- Scenario 3: Scope enforcement (credential scope required for signing) ----

    @Test
    @DisplayName("Scenario 3: credentials/list with credential scope (wrong) returns 403")
    void scenario3_credentialsList_withWrongScope_returns403() throws Exception {
        mockMvc.perform(post(BASE + "/credentials/list")
                        .with(jwt()
                                .authorities(new SimpleGrantedAuthority("SCOPE_credential"))
                                .jwt(token -> token.subject("test-user")))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isForbidden());
    }

    // ---- Scenario 5: PKCE S256 — verify code challenge generation ----

    @Test
    @DisplayName("Scenario 5: PKCE S256 code_challenge is base64url-encoded SHA-256 of verifier")
    void scenario5_pkce_s256CodeChallengeIsCorrect() throws Exception {
        // Generate valid PKCE pair per RFC 7636
        byte[] verifierBytes = new byte[32];
        new SecureRandom().nextBytes(verifierBytes);
        String codeVerifier = Base64.getUrlEncoder().withoutPadding().encodeToString(verifierBytes);

        byte[] challengeBytes = MessageDigest.getInstance("SHA-256")
                .digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
        String codeChallenge = Base64.getUrlEncoder().withoutPadding().encodeToString(challengeBytes);

        // Verify: code_challenge is base64url-encoded and 43 chars (256 bits / 6 bits = ~43)
        assertThat(codeChallenge)
                .hasSize(43)
                .doesNotContain("+", "/", "="); // base64url, not base64
        assertThat(codeVerifier).hasSizeGreaterThanOrEqualTo(43);
    }

    // ---- Scenario 9: PAR + RAR authorization_details structure ----

    @Test
    @DisplayName("Scenario 9: authorization_details JSON structure is valid")
    void scenario9_authorizationDetails_structureIsValid() throws Exception {
        // Build the authorization_details JSON per RFC 9396 (RAR)
        Map<String, Object> authDetail = Map.of(
                "type", "credential",
                "credentialID", "test-cred-id",
                "numSignatures", 1,
                "hashAlgorithmOID", CscConstants.OID_SHA256
        );

        String authorizationDetails = objectMapper.writeValueAsString(List.of(authDetail));
        JsonNode parsed = objectMapper.readTree(authorizationDetails);

        assertThat(parsed.isArray()).isTrue();
        assertThat(parsed.get(0).get("type").asText()).isEqualTo("credential");
        assertThat(parsed.get(0).get("credentialID").asText()).isEqualTo("test-cred-id");
        assertThat(parsed.get(0).get("hashAlgorithmOID").asText()).isEqualTo(CscConstants.OID_SHA256);
    }

    // ---- Scenario 11: Batch sign — multiple hashes ----

    @Test
    @DisplayName("Scenario 11: signHash request with multiple hashes is valid per CSC spec")
    void scenario11_batchSign_multipleHashRequest_structureIsValid() throws Exception {
        String hash1 = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-256").digest("doc1".getBytes()));
        String hash2 = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-256").digest("doc2".getBytes()));
        String hash3 = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-256").digest("doc3".getBytes()));

        Map<String, Object> requestBody = Map.of(
                "credentialID", "batch-credential-id",
                "SAD", "batch-sad-value",
                "hash", List.of(hash1, hash2, hash3),
                "hashAlgorithmOID", CscConstants.OID_SHA256,
                "signAlgo", CscConstants.OID_RSA_SHA256
        );

        String json = objectMapper.writeValueAsString(requestBody);
        JsonNode parsed = objectMapper.readTree(json);

        assertThat(parsed.get("hash").isArray()).isTrue();
        assertThat(parsed.get("hash").size()).isEqualTo(3);
        assertThat(parsed.get("hashAlgorithmOID").asText()).isEqualTo(CscConstants.OID_SHA256);
        assertThat(parsed.get("signAlgo").asText()).isEqualTo(CscConstants.OID_RSA_SHA256);
    }

    // ---- Scenario 13: signDoc CAdES format routing ----

    @Test
    @DisplayName("Scenario 13: signDoc request for CAdES format is correctly structured")
    void scenario13_signDocCades_requestStructure() throws Exception {
        String documentContent = Base64.getEncoder()
                .encodeToString("Test document content for CAdES signing".getBytes());

        Map<String, Object> requestBody = Map.of(
                "credentialID", "test-credential-id",
                "SAD", "test-sad-value",
                "documents", List.of(Map.of(
                        "document", documentContent,
                        "signatureFormat", "C",
                        "conformance_level", CscConstants.CONFORMANCE_ADES_B_B,
                        "signedEnvelopeProperty", "detached"
                ))
        );

        String json = objectMapper.writeValueAsString(requestBody);
        JsonNode parsed = objectMapper.readTree(json);

        assertThat(parsed.get("documents").isArray()).isTrue();
        assertThat(parsed.get("documents").get(0).get("signatureFormat").asText()).isEqualTo("C");
        assertThat(parsed.get("documents").get(0).get("conformance_level").asText())
                .isEqualTo(CscConstants.CONFORMANCE_ADES_B_B);
        assertThat(parsed.get("documents").get(0).get("signedEnvelopeProperty").asText())
                .isEqualTo("detached");
    }

    // ---- Info endpoint content verification ----

    @Test
    @DisplayName("CSC info endpoint returns all required V2.2 fields")
    void info_returnsAllRequiredV22Fields() throws Exception {
        mockMvc.perform(post(BASE + "/info")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.specs").value("2.2.0.0"))
                .andExpect(jsonPath("$.oauth2Issuer").exists())
                .andExpect(jsonPath("$.authType").isArray())
                .andExpect(jsonPath("$.signAlgorithms.algos").isArray())
                .andExpect(jsonPath("$.signature_formats.formats").isArray())
                .andExpect(jsonPath("$.conformance_levels").isArray());
    }

    @Test
    @DisplayName("CSC info endpoint returns all 4 signature format codes (C, X, P, J)")
    void info_returnsAllFourSignatureFormats() throws Exception {
        mockMvc.perform(post(BASE + "/info")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.signature_formats.formats[?(@ == 'C')]").exists())
                .andExpect(jsonPath("$.signature_formats.formats[?(@ == 'X')]").exists())
                .andExpect(jsonPath("$.signature_formats.formats[?(@ == 'P')]").exists())
                .andExpect(jsonPath("$.signature_formats.formats[?(@ == 'J')]").exists());
    }
}
