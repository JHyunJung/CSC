package com.csc.rssp.auth.config;

import com.csc.rssp.auth.validator.CscPkceValidator;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2AuthorizationCodeRequestAuthenticationConverter;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AuthenticationConverter;

/**
 * AU-004 — Custom authorization request converter that enforces PKCE S256.
 * Wraps the default converter and validates code_challenge_method = S256.
 */
public class CscAuthorizationRequestConverter implements AuthenticationConverter {

    private final OAuth2AuthorizationCodeRequestAuthenticationConverter delegate;
    private final CscPkceValidator pkceValidator;

    public CscAuthorizationRequestConverter(CscPkceValidator pkceValidator) {
        this.delegate = new OAuth2AuthorizationCodeRequestAuthenticationConverter();
        this.pkceValidator = pkceValidator;
    }

    @Override
    public Authentication convert(HttpServletRequest request) {
        // Validate PKCE before delegating
        pkceValidator.validate(request);
        return delegate.convert(request);
    }
}
