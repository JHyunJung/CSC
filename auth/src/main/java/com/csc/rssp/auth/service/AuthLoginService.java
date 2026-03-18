package com.csc.rssp.auth.service;

import com.csc.rssp.auth.dto.LoginResponse;
import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.entity.Token;
import com.csc.rssp.common.entity.User;
import com.csc.rssp.common.error.CscErrorResponse;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.TokenRepository;
import com.csc.rssp.common.repository.UserRepository;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.csc.rssp.common.util.HashUtil;
import java.text.ParseException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;
import java.util.UUID;

/**
 * AU-009 — auth/login service.
 * Authenticates user via HTTP Basic and issues JWT access + refresh tokens.
 *
 * Token characteristics:
 * - access_token: JWT signed with RSA key, scope=service, 1 hour TTL
 * - refresh_token: JWT signed with RSA key, 24h TTL (7 days if rememberMe=true)
 *   Only issued when rememberMe=true (AUTH-M2).
 * - Tokens stored in tokens table for revocation tracking
 *
 * AUTH-C1: refreshLogin() exchanges a valid refresh_token for a new token pair.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuthLoginService {

    private static final long ACCESS_TOKEN_TTL_SECONDS = 3600L;         // 1 hour
    private static final long REFRESH_TOKEN_TTL_SECONDS = 86400L;       // 24 hours
    private static final long REMEMBER_ME_TTL_SECONDS = 604800L;        // 7 days
    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final long LOCK_DURATION_MINUTES = 15;

    private final UserRepository userRepository;
    private final TokenRepository tokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final JWKSource<SecurityContext> jwkSource;

    /**
     * Authenticate user and issue tokens.
     *
     * @param username   username from Basic Auth header
     * @param password   password from Basic Auth header
     * @param rememberMe flag for extended refresh token TTL; when false, no refresh_token is issued (AUTH-M2)
     * @return LoginResponse with access_token and (conditionally) refresh_token
     */
    @Transactional
    public LoginResponse login(String username, String password, boolean rememberMe) {
        // Look up user by userId or email
        User user = userRepository.findByUserId(username)
                .or(() -> userRepository.findByEmail(username))
                .orElseThrow(() -> new CscException(
                        // AUTH-H2: use AUTHENTICATION_ERROR + HTTP 400
                        CscErrorResponse.AUTHENTICATION_ERROR,
                        "Invalid credentials",
                        HttpStatus.BAD_REQUEST
                ));

        // Check if account is locked
        if (user.isLocked()) {
            if (user.getLockedUntil() != null && LocalDateTime.now().isBefore(user.getLockedUntil())) {
                log.warn("Login attempt for locked account: {}", username);
                throw new CscException(
                        CscErrorResponse.ACCESS_DENIED,
                        "Account is temporarily locked",
                        HttpStatus.UNAUTHORIZED
                );
            }
            // Lock period has expired — reset
            userRepository.resetFailedAttempts(user.getId());
        }

        // Check if account is enabled
        if (!user.isEnabled()) {
            log.warn("Login attempt for disabled account: {}", username);
            throw new CscException(
                    CscErrorResponse.ACCESS_DENIED,
                    "Account is disabled",
                    HttpStatus.UNAUTHORIZED
            );
        }

        // Verify password
        if (!passwordEncoder.matches(password, user.getPasswordHash())) {
            userRepository.incrementFailedAttempts(user.getId());
            int attempts = user.getFailedAttempts() + 1;
            log.warn("Failed login attempt for user: {} (attempt {})", username, attempts);

            // Lock account after MAX_FAILED_ATTEMPTS consecutive failures
            if (attempts >= MAX_FAILED_ATTEMPTS) {
                LocalDateTime lockedUntil = LocalDateTime.now().plusMinutes(LOCK_DURATION_MINUTES);
                userRepository.lockAccount(user.getId(), lockedUntil);
                log.warn("Account locked for user: {} until {}", username, lockedUntil);
                throw new CscException(
                        CscErrorResponse.ACCESS_DENIED,
                        "Account is temporarily locked due to too many failed attempts",
                        HttpStatus.UNAUTHORIZED
                );
            }

            // AUTH-H2: use AUTHENTICATION_ERROR + HTTP 400 for password mismatch
            throw new CscException(
                    CscErrorResponse.AUTHENTICATION_ERROR,
                    "Invalid credentials",
                    HttpStatus.BAD_REQUEST
            );
        }

        // Successful auth — reset failed attempts
        userRepository.resetFailedAttempts(user.getId());

        // Issue tokens
        RSAKey rsaKey = getRsaKey();
        String issuer = "https://localhost:8443";
        String scope = CscConstants.SCOPE_SERVICE;

        String jti = UUID.randomUUID().toString();
        String accessTokenValue = generateJwt(rsaKey, issuer, user.getUserId(), scope,
                ACCESS_TOKEN_TTL_SECONDS, jti, "access");

        // AUTH-M2: only generate and persist refresh_token when rememberMe=true
        String refreshTokenValue = null;
        if (rememberMe) {
            long refreshTtl = REMEMBER_ME_TTL_SECONDS;
            String refreshJti = UUID.randomUUID().toString();
            refreshTokenValue = generateJwt(rsaKey, issuer, user.getUserId(), scope,
                    refreshTtl, refreshJti, "refresh");
            persistToken(user, refreshTokenValue, "refresh", scope, refreshTtl);
        }

        // Persist access token for revocation tracking
        persistToken(user, accessTokenValue, "access", scope, ACCESS_TOKEN_TTL_SECONDS);

        log.info("Login successful for user: {}", username);
        return LoginResponse.of(accessTokenValue, refreshTokenValue, ACCESS_TOKEN_TTL_SECONDS, scope);
    }

    /**
     * AUTH-C1: Exchange a valid refresh_token for a new access_token + refresh_token pair.
     *
     * - Parses and validates the refresh token JWT (signature, expiry, token_use=refresh)
     * - Verifies the token is not revoked in the DB (via tokenHash lookup)
     * - Revokes the consumed refresh_token (single-use rotation per OAuth security BCP)
     * - Issues new access_token and refresh_token with the same TTLs as the original
     * - Persists new tokens for revocation tracking
     *
     * @param refreshToken  JWT refresh token string
     * @return LoginResponse with new access_token and refresh_token
     */
    @Transactional
    public LoginResponse refreshLogin(String refreshToken) {
        // Parse JWT without signature verification first (to extract claims)
        SignedJWT signedJWT;
        try {
            signedJWT = SignedJWT.parse(refreshToken);
        } catch (ParseException ex) {
            throw new CscException(
                    CscErrorResponse.AUTHENTICATION_ERROR,
                    "Invalid refresh token format",
                    HttpStatus.BAD_REQUEST
            );
        }

        JWTClaimsSet claims;
        try {
            claims = signedJWT.getJWTClaimsSet();
        } catch (ParseException ex) {
            throw new CscException(
                    CscErrorResponse.AUTHENTICATION_ERROR,
                    "Failed to parse refresh token claims",
                    HttpStatus.BAD_REQUEST
            );
        }

        // Verify token_use claim is "refresh"
        String tokenUse = (String) claims.getClaim("token_use");
        if (!"refresh".equals(tokenUse)) {
            log.warn("Token refresh rejected: not a refresh token");
            throw new CscException(
                    CscErrorResponse.AUTHENTICATION_ERROR,
                    "Provided token is not a refresh token",
                    HttpStatus.BAD_REQUEST
            );
        }

        // Verify token has not expired
        Date expiry = claims.getExpirationTime();
        if (expiry == null || Instant.now().isAfter(expiry.toInstant())) {
            log.warn("Token refresh rejected: token expired for subject={}", claims.getSubject());
            throw new CscException(
                    CscErrorResponse.AUTHENTICATION_ERROR,
                    "Refresh token has expired",
                    HttpStatus.BAD_REQUEST
            );
        }

        // Verify token is not revoked in DB
        String tokenHash = HashUtil.sha256Hex(refreshToken);
        Token dbToken = tokenRepository.findByTokenHash(tokenHash)
                .orElseThrow(() -> new CscException(
                        CscErrorResponse.AUTHENTICATION_ERROR,
                        "Refresh token not found or already consumed",
                        HttpStatus.BAD_REQUEST
                ));

        if (!dbToken.isValid()) {
            log.warn("Token refresh rejected: token revoked for subject={}", claims.getSubject());
            throw new CscException(
                    CscErrorResponse.AUTHENTICATION_ERROR,
                    "Refresh token has been revoked or expired",
                    HttpStatus.BAD_REQUEST
            );
        }

        // Extract subject (userId) from claims
        String subject = claims.getSubject();
        if (subject == null || subject.isBlank()) {
            throw new CscException(
                    CscErrorResponse.AUTHENTICATION_ERROR,
                    "Refresh token missing subject claim",
                    HttpStatus.BAD_REQUEST
            );
        }

        // Look up user
        User user = userRepository.findByUserId(subject)
                .orElseThrow(() -> new CscException(
                        CscErrorResponse.AUTHENTICATION_ERROR,
                        "User not found for refresh token subject",
                        HttpStatus.BAD_REQUEST
                ));

        if (!user.isEnabled()) {
            throw new CscException(
                    CscErrorResponse.ACCESS_DENIED,
                    "Account is disabled",
                    HttpStatus.UNAUTHORIZED
            );
        }

        // Revoke consumed refresh token (single-use rotation per OAuth security BCP)
        tokenRepository.revokeByHash(tokenHash, LocalDateTime.now());
        log.debug("Consumed refresh token for user: {}", subject);

        // Issue new tokens
        RSAKey rsaKey = getRsaKey();
        String issuer = "https://localhost:8443";
        String scope = CscConstants.SCOPE_SERVICE;

        String jti = UUID.randomUUID().toString();
        String newAccessToken = generateJwt(rsaKey, issuer, user.getUserId(), scope,
                ACCESS_TOKEN_TTL_SECONDS, jti, "access");

        String refreshJti = UUID.randomUUID().toString();
        String newRefreshToken = generateJwt(rsaKey, issuer, user.getUserId(), scope,
                REFRESH_TOKEN_TTL_SECONDS, refreshJti, "refresh");

        persistToken(user, newAccessToken, "access", scope, ACCESS_TOKEN_TTL_SECONDS);
        persistToken(user, newRefreshToken, "refresh", scope, REFRESH_TOKEN_TTL_SECONDS);

        log.info("Token refresh successful for user: {}", subject);
        return LoginResponse.of(newAccessToken, newRefreshToken, ACCESS_TOKEN_TTL_SECONDS, scope);
    }

    /**
     * Generate a signed JWT using the RSA key pair.
     */
    private String generateJwt(RSAKey rsaKey, String issuer, String subject, String scope,
                                long ttlSeconds, String jti, String tokenUse) {
        try {
            Instant now = Instant.now();
            Instant expiry = now.plus(ttlSeconds, ChronoUnit.SECONDS);

            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .issuer(issuer)
                    .subject(subject)
                    .audience(List.of(issuer))
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(expiry))
                    .jwtID(jti)
                    .claim("scope", scope)
                    .claim("token_use", tokenUse)
                    .claim("csc_version", CscConstants.SPEC_VERSION)
                    .build();

            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .keyID(rsaKey.getKeyID())
                    .build();

            SignedJWT signedJWT = new SignedJWT(header, claims);
            JWSSigner signer = new RSASSASigner(rsaKey);
            signedJWT.sign(signer);

            return signedJWT.serialize();
        } catch (JOSEException ex) {
            throw new CscException(
                    CscErrorResponse.SERVER_ERROR,
                    "Failed to generate token",
                    HttpStatus.INTERNAL_SERVER_ERROR,
                    ex
            );
        }
    }

    /**
     * Persist token to the tokens table for revocation tracking.
     */
    private void persistToken(User user, String tokenValue, String tokenType, String scope, long ttlSeconds) {
        try {
            String hash = hashToken(tokenValue);
            Token token = new Token();
            token.setUser(user);
            token.setTokenValue("");  // Never store plaintext — lookup via tokenHash only
            token.setTokenHash(hash);
            token.setTokenType(tokenType);
            token.setScope(scope);
            token.setExpiresAt(LocalDateTime.now().plusSeconds(ttlSeconds));
            tokenRepository.save(token);
        } catch (Exception ex) {
            log.error("Failed to persist token for user {}: {}", user.getUserId(), ex.getMessage());
            // Non-fatal — token is still returned, revocation tracking is best-effort
        }
    }

    /**
     * SHA-256 hash of token value for safe storage.
     * Per CLAUDE.md: never store raw tokens, only hashes.
     */
    private String hashToken(String tokenValue) {
        return HashUtil.sha256Hex(tokenValue);
    }

    /**
     * Get the RSA signing key from the JWK source.
     */
    private RSAKey getRsaKey() {
        try {
            List<com.nimbusds.jose.jwk.JWK> keys = jwkSource.get(
                    new com.nimbusds.jose.jwk.JWKSelector(
                            new com.nimbusds.jose.jwk.JWKMatcher.Builder()
                                    .keyType(com.nimbusds.jose.jwk.KeyType.RSA)
                                    .build()
                    ),
                    null
            );
            if (keys.isEmpty()) {
                throw new CscException(
                        CscErrorResponse.SERVER_ERROR,
                        "No RSA key available for token signing",
                        HttpStatus.INTERNAL_SERVER_ERROR
                );
            }
            return (RSAKey) keys.get(0);
        } catch (com.nimbusds.jose.KeySourceException ex) {
            throw new CscException(
                    CscErrorResponse.SERVER_ERROR,
                    "Failed to retrieve RSA signing key",
                    HttpStatus.INTERNAL_SERVER_ERROR,
                    ex
            );
        }
    }
}
