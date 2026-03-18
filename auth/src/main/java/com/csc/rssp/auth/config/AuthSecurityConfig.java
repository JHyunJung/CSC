package com.csc.rssp.auth.config;

import com.csc.rssp.common.constants.CscConstants;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.web.SecurityFilterChain;

/**
 * AU-011 — Resource server and scope-based access control.
 * Order(2) — processed after the AS filter chain.
 *
 * Scope → endpoint mapping:
 *   service              → /csc/v2/info, /csc/v2/credentials/list, /csc/v2/credentials/info
 *   credential           → /csc/v2/credentials/info, /csc/v2/signatures/signHash, /csc/v2/signatures/signDoc
 *   credential-creation  → /csc/v2/credentials/create
 *   credential-deletion  → /csc/v2/credentials/delete
 */
@Configuration
@EnableWebSecurity
public class AuthSecurityConfig {

    private static final String SCOPE_PREFIX = "SCOPE_";

    @Bean
    @Order(2)
    public SecurityFilterChain resourceServerSecurityFilterChain(HttpSecurity http) throws Exception {
        http
                .securityMatcher(CscConstants.BASE_PATH + "/**")
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        // Public endpoints — no auth required
                        .requestMatchers(CscConstants.BASE_PATH + "/info").permitAll()

                        // auth/login: accepts Basic auth — permit all, service validates credentials
                        .requestMatchers(CscConstants.BASE_PATH + "/auth/login").permitAll()

                        // PAR endpoint — client credentials (handled by controller)
                        .requestMatchers(CscConstants.BASE_PATH + "/oauth2/pushed_authorize").permitAll()

                        // AU-011: Scope-based access control
                        // service scope endpoints
                        .requestMatchers(CscConstants.BASE_PATH + "/credentials/list")
                                .hasAnyAuthority(
                                        SCOPE_PREFIX + CscConstants.SCOPE_SERVICE)
                        .requestMatchers(CscConstants.BASE_PATH + "/credentials/info")
                                .hasAnyAuthority(
                                        SCOPE_PREFIX + CscConstants.SCOPE_SERVICE,
                                        SCOPE_PREFIX + CscConstants.SCOPE_CREDENTIAL)

                        // credential scope endpoints
                        .requestMatchers(CscConstants.BASE_PATH + "/signatures/signHash")
                                .hasAuthority(SCOPE_PREFIX + CscConstants.SCOPE_CREDENTIAL)
                        .requestMatchers(CscConstants.BASE_PATH + "/signatures/signDoc")
                                .hasAuthority(SCOPE_PREFIX + CscConstants.SCOPE_CREDENTIAL)

                        // credential-creation scope
                        .requestMatchers(CscConstants.BASE_PATH + "/credentials/create")
                                .hasAuthority(SCOPE_PREFIX + CscConstants.SCOPE_CREDENTIAL_CREATION)

                        // credential-deletion scope
                        .requestMatchers(CscConstants.BASE_PATH + "/credentials/delete")
                                .hasAuthority(SCOPE_PREFIX + CscConstants.SCOPE_CREDENTIAL_DELETION)

                        // auth/revoke — any authenticated user
                        .requestMatchers(CscConstants.BASE_PATH + "/auth/revoke").authenticated()

                        // All remaining CSC endpoints require authentication
                        .requestMatchers(CscConstants.BASE_PATH + "/**").authenticated()

                        .anyRequest().denyAll()
                )
                // Resource server — validate JWT tokens issued by this AS
                .oauth2ResourceServer(rs -> rs
                        .jwt(jwt -> jwt.jwtAuthenticationConverter(jwtAuthenticationConverter()))
                );

        return http.build();
    }

    /**
     * Convert JWT scopes → Spring Security GrantedAuthority with SCOPE_ prefix.
     */
    @Bean
    public JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtGrantedAuthoritiesConverter grantedAuthoritiesConverter = new JwtGrantedAuthoritiesConverter();
        grantedAuthoritiesConverter.setAuthorityPrefix("SCOPE_");
        grantedAuthoritiesConverter.setAuthoritiesClaimName("scope");

        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(grantedAuthoritiesConverter);
        return converter;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }
}
