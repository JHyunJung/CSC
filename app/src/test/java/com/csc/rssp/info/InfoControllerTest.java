package com.csc.rssp.info;

import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.dto.info.InfoResponse;
import com.csc.rssp.config.CscOAuth2Properties;
import com.csc.rssp.config.CscRsspProperties;
import com.csc.rssp.controller.InfoController;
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
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * QA-001 — Unit tests for InfoController (BE-008).
 * Tests CSC V2.2 compliance of the /csc/v2/info endpoint.
 */
@WebMvcTest(controllers = InfoController.class)
@Import({InfoService.class, InfoControllerTest.TestConfig.class})
class InfoControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @TestConfiguration
    static class TestConfig {

        @Bean
        public CscRsspProperties cscRsspProperties() {
            return new CscRsspProperties(
                    "Test RSSP",
                    "https://test.example.com/logo.png",
                    "KR",
                    "en-US",
                    "Test RSSP Server",
                    "https://localhost:8443"
            );
        }

        @Bean
        public CscOAuth2Properties cscOAuth2Properties() {
            return new CscOAuth2Properties(
                    "https://localhost:8443",
                    "test-client"
            );
        }

        /**
         * Disable security for controller unit tests — focus on controller logic.
         */
        @Bean
        public SecurityFilterChain testSecurityFilterChain(HttpSecurity http) throws Exception {
            http.csrf(AbstractHttpConfigurer::disable)
                    .authorizeHttpRequests(auth -> auth.anyRequest().permitAll());
            return http.build();
        }
    }

    @Test
    @DisplayName("POST /csc/v2/info returns 200 with valid CSC V2.2 response structure")
    void info_returnsValidCscV22Response() throws Exception {
        MvcResult result = mockMvc.perform(post(CscConstants.BASE_PATH + "/info")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.specs").value(CscConstants.SPEC_VERSION))
                .andExpect(jsonPath("$.name").value("Test RSSP"))
                .andExpect(jsonPath("$.region").value("KR"))
                .andExpect(jsonPath("$.lang").value("en-US"))
                .andExpect(jsonPath("$.authType").isArray())
                .andExpect(jsonPath("$.methods").isArray())
                .andExpect(jsonPath("$.signAlgorithms").exists())
                .andExpect(jsonPath("$.signAlgorithms.algos").isArray())
                .andExpect(jsonPath("$.signature_formats").exists())
                .andExpect(jsonPath("$.signature_formats.formats").isArray())
                .andExpect(jsonPath("$.signature_formats.envelope_properties").isArray())
                .andExpect(jsonPath("$.conformance_levels").isArray())
                .andExpect(jsonPath("$.documentTypes").isArray())
                .andExpect(jsonPath("$.hashAlgorithms").isArray())
                .andReturn();

        InfoResponse response = objectMapper.readValue(
                result.getResponse().getContentAsString(), InfoResponse.class);

        // Verify spec version
        assertThat(response.specs()).isEqualTo("2.2.0.0");

        // Verify authType contains oauth2code
        assertThat(response.authType()).contains(CscConstants.AUTH_TYPE_OAUTH2_CODE);

        // Verify signature_formats contains all 4 format codes
        assertThat(response.signatureFormats().formats())
                .containsExactlyInAnyOrder("C", "X", "P", "J");

        // Verify envelope_properties
        assertThat(response.signatureFormats().envelopeProperties())
                .contains("attached", "detached");

        // Verify conformance levels
        assertThat(response.conformanceLevels()).contains(
                CscConstants.CONFORMANCE_ADES_B_B, CscConstants.CONFORMANCE_ADES_B_T);

        // Verify RSA SHA-256 OID present
        assertThat(response.signAlgorithms().algos()).contains(CscConstants.OID_RSA_SHA256);

        // Verify oauth2 is null (PM decision: use oauth2Issuer only)
        assertThat(response.oauth2()).isNull();

        // Verify oauth2Issuer field present
        assertThat(response.oauth2Issuer()).isNotNull();

        // Verify hashAlgorithms present
        assertThat(response.hashAlgorithms()).isNotEmpty();
        assertThat(response.hashAlgorithms().get(0).hashAlgorithmOID()).isEqualTo(CscConstants.OID_SHA256);

        // Verify documentTypes uses sod/sfd
        assertThat(response.documentTypes()).contains("sod", "sfd");
    }

    @Test
    @DisplayName("POST /csc/v2/info accepts empty body (optional request)")
    void info_acceptsEmptyBody() throws Exception {
        mockMvc.perform(post(CscConstants.BASE_PATH + "/info"))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("POST /csc/v2/info returns all mandatory supported methods")
    void info_returnsMandatoryMethods() throws Exception {
        mockMvc.perform(post(CscConstants.BASE_PATH + "/info")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.methods[?(@ == 'credentials/list')]").exists())
                .andExpect(jsonPath("$.methods[?(@ == 'credentials/info')]").exists())
                .andExpect(jsonPath("$.methods[?(@ == 'signatures/signHash')]").exists());
    }

    @Test
    @DisplayName("POST /csc/v2/info returns all 5 signature algorithm OIDs")
    void info_returnsSignatureAlgorithmOids() throws Exception {
        mockMvc.perform(post(CscConstants.BASE_PATH + "/info")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                // RSA SHA-256, SHA-384, SHA-512
                .andExpect(jsonPath("$.signAlgorithms.algos[?(@ == '1.2.840.113549.1.1.11')]").exists())
                .andExpect(jsonPath("$.signAlgorithms.algos[?(@ == '1.2.840.113549.1.1.12')]").exists())
                .andExpect(jsonPath("$.signAlgorithms.algos[?(@ == '1.2.840.113549.1.1.13')]").exists())
                // ECDSA SHA-256, SHA-384
                .andExpect(jsonPath("$.signAlgorithms.algos[?(@ == '1.2.840.10045.4.3.2')]").exists())
                .andExpect(jsonPath("$.signAlgorithms.algos[?(@ == '1.2.840.10045.4.3.3')]").exists())
                // RSASSA-PSS in algoParams
                .andExpect(jsonPath("$.signAlgorithms.algoParams[?(@ == '1.2.840.113549.1.1.10')]").exists());
    }
}
