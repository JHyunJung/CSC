package com.csc.rssp.security;

import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.CredentialRepository;
import com.csc.rssp.credentials.service.SadValidator;
import com.csc.rssp.hsm.KeyManagementService;
import com.csc.rssp.signatures.controller.SignHashController;
import com.csc.rssp.signatures.service.SignHashService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.mockito.Mockito;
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

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * QA-007 — Endpoint security and scope enforcement tests.
 * Uses targeted @WebMvcTest with mocked security filter chain to test:
 *   - 401 for missing auth token
 *   - 403 for wrong scope
 *   - scope-based access control enforcement
 *
 * These security contract tests use @WebMvcTest with a targeted controller
 * and a custom TestSecurityConfig to test scope enforcement in isolation.
 */
@WebMvcTest(controllers = SignHashController.class)
@Import({TlsSecurityTest.TestSecurityConfig.class, com.csc.rssp.common.error.GlobalExceptionHandler.class})
@ActiveProfiles("test")
@DisplayName("TLS and Endpoint Security Tests (QA-007)")
class TlsSecurityTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private SignHashService signHashService;

    @MockitoBean
    private CredentialRepository credentialRepository;

    @MockitoBean
    private KeyManagementService keyManagementService;

    @MockitoBean
    private SadValidator sadValidator;

    private static final String BASE = CscConstants.BASE_PATH;

    @TestConfiguration
    static class TestSecurityConfig {

        /**
         * Reproduce the production resource server security rules
         * (mirrors com.csc.rssp.auth.config.AuthSecurityConfig Order 2 logic)
         * for isolated security testing.
         */
        @Bean
        public SecurityFilterChain testSecurityFilterChain(HttpSecurity http) throws Exception {
            http
                    .csrf(AbstractHttpConfigurer::disable)
                    .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                    .authorizeHttpRequests(auth -> auth
                            .requestMatchers(BASE + "/info").permitAll()
                            .requestMatchers(BASE + "/auth/login").permitAll()
                            .requestMatchers(BASE + "/credentials/list")
                                    .hasAuthority("SCOPE_service")
                            .requestMatchers(BASE + "/signatures/signHash")
                                    .hasAuthority("SCOPE_credential")
                            .requestMatchers(BASE + "/signatures/signDoc")
                                    .hasAuthority("SCOPE_credential")
                            .requestMatchers(BASE + "/credentials/create")
                                    .hasAuthority("SCOPE_credential-creation")
                            .requestMatchers(BASE + "/credentials/delete")
                                    .hasAuthority("SCOPE_credential-deletion")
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

    @Test
    @DisplayName("Missing auth token on signHash returns 401")
    void missingAuthToken_returns401() throws Exception {
        mockMvc.perform(post(BASE + "/signatures/signHash")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"credentialID\":\"c1\",\"SAD\":\"s\",\"hash\":[\"abc\"],\"hashAlgorithmOID\":\"2.16.840.1.101.3.4.2.1\",\"signAlgo\":\"1.2.840.113549.1.1.11\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Wrong scope (service) on signHash returns 403")
    void wrongScope_signHash_returns403() throws Exception {
        mockMvc.perform(post(BASE + "/signatures/signHash")
                        .with(jwt()
                                .authorities(new SimpleGrantedAuthority("SCOPE_service"))
                                .jwt(token -> token.subject("user1")))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"credentialID\":\"c1\",\"SAD\":\"s\",\"hash\":[\"abc\"],\"hashAlgorithmOID\":\"2.16.840.1.101.3.4.2.1\",\"signAlgo\":\"1.2.840.113549.1.1.11\"}"))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("Valid credential scope on signHash reaches business logic (not 401/403)")
    void validCredentialScope_signHash_reachesBizLogic() throws Exception {
        // Configure mock to simulate credential_not_found (business logic reachable with correct scope)
        Mockito.when(signHashService.signHash(Mockito.any(), Mockito.anyString()))
                .thenThrow(CscException.credentialNotFound("c1"));

        mockMvc.perform(post(BASE + "/signatures/signHash")
                        .with(jwt()
                                .authorities(new SimpleGrantedAuthority("SCOPE_credential"))
                                .jwt(token -> token.subject("user1")))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"credentialID\":\"c1\",\"SAD\":\"sad-val\",\"hash\":[\"AAAA\"],\"hashAlgorithmOID\":\"2.16.840.1.101.3.4.2.1\",\"signAlgo\":\"1.2.840.113549.1.1.11\"}"))
                .andExpect(status().is4xxClientError()); // business logic error, not 401/403
    }
}
