package com.csc.rssp.auth.config;

import com.csc.rssp.auth.customizer.CscTokenCustomizer;
import com.csc.rssp.auth.validator.CscPkceValidator;
import com.csc.rssp.common.constants.CscConstants;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2RefreshTokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.DelegatingOAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2AccessTokenGenerator;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;

import org.springframework.beans.factory.annotation.Value;

import java.time.Duration;
import java.util.UUID;

/**
 * AU-001, AU-002, AU-004 — Spring Authorization Server configuration.
 * Configures the AS SecurityFilterChain with PKCE enforcement and CSC scopes.
 *
 * Spring AS handles: /oauth2/authorize, /oauth2/token, /oauth2/revoke, /oauth2/jwks
 * Custom CSC endpoints: /csc/v2/auth/login, /csc/v2/auth/revoke, /csc/v2/oauth2/pushed_authorize
 */
@Configuration
public class AuthorizationServerConfig {

    @Value("${csc.oauth2.client-id:csc-client}")
    private String clientId;

    @Value("${csc.oauth2.client-secret:{noop}csc-secret}")
    private String clientSecret;

    /**
     * AU-001 — Authorization Server SecurityFilterChain.
     * Order(1) — higher priority than the resource server filter chain.
     */
    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServerSecurityFilterChain(
            HttpSecurity http,
            CscPkceValidator cscPkceValidator) throws Exception {

        OAuth2AuthorizationServerConfigurer authorizationServerConfigurer =
                OAuth2AuthorizationServerConfigurer.authorizationServer();

        http
                .securityMatcher(authorizationServerConfigurer.getEndpointsMatcher())
                .with(authorizationServerConfigurer, authServer -> authServer
                        .authorizationEndpoint(endpoint -> endpoint
                                // AU-004: Custom PKCE validator — S256 only, reject plain
                                .authorizationRequestConverter(new CscAuthorizationRequestConverter(cscPkceValidator))
                        )
                        .oidc(Customizer.withDefaults())
                )
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .exceptionHandling(exceptions -> exceptions
                        .defaultAuthenticationEntryPointFor(
                                new LoginUrlAuthenticationEntryPoint("/login"),
                                new MediaTypeRequestMatcher(MediaType.TEXT_HTML)
                        )
                );

        return http.build();
    }

    /**
     * AU-001, AU-002 — RegisteredClient with all 4 CSC scopes + PKCE enforcement.
     * In-memory repository for v1. DB-backed in v2.
     *
     * Token settings:
     * - access_token: 1 hour
     * - refresh_token: 24 hours
     * - refresh token reuse: false (rotation per OAuth security BCP)
     */
    @Bean
    public RegisteredClientRepository registeredClientRepository() {
        RegisteredClient cscClient = RegisteredClient
                .withId(UUID.randomUUID().toString())
                .clientId(clientId)
                .clientSecret(clientSecret)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
                // Grant types
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                // Redirect URI
                .redirectUri("https://localhost:8443/callback")
                // AU-002: 4 CSC scopes
                .scope(CscConstants.SCOPE_SERVICE)
                .scope(CscConstants.SCOPE_CREDENTIAL)
                .scope(CscConstants.SCOPE_CREDENTIAL_CREATION)
                .scope(CscConstants.SCOPE_CREDENTIAL_DELETION)
                .scope(OidcScopes.OPENID)
                // AU-004: PKCE mandatory, S256 only
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(true)
                        .requireAuthorizationConsent(false)
                        .build())
                // Token settings
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofHours(1))
                        .refreshTokenTimeToLive(Duration.ofHours(24))
                        .reuseRefreshTokens(false) // rotation enabled
                        .build())
                .build();

        return new InMemoryRegisteredClientRepository(cscClient);
    }

    /**
     * AU-001 — Authorization Server settings (issuer URI).
     */
    @Bean
    public AuthorizationServerSettings authorizationServerSettings() {
        return AuthorizationServerSettings.builder()
                .issuer("https://localhost:8443")
                .build();
    }

    /**
     * AU-005 — Token generator: JWT access tokens + opaque refresh tokens.
     * CscTokenCustomizer is applied via the JwtGenerator customizer.
     */
    @Bean
    public OAuth2TokenGenerator<?> tokenGenerator(
            JWKSource<SecurityContext> jwkSource,
            CscTokenCustomizer tokenCustomizer) {

        JwtGenerator jwtGenerator = new JwtGenerator(new NimbusJwtEncoder(jwkSource));
        jwtGenerator.setJwtCustomizer(tokenCustomizer);

        OAuth2AccessTokenGenerator accessTokenGenerator = new OAuth2AccessTokenGenerator();
        OAuth2RefreshTokenGenerator refreshTokenGenerator = new OAuth2RefreshTokenGenerator();

        return new DelegatingOAuth2TokenGenerator(
                jwtGenerator,
                accessTokenGenerator,
                refreshTokenGenerator
        );
    }
}
