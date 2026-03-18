package com.csc.rssp.auth.service;

import com.csc.rssp.auth.dto.LoginResponse;
import com.csc.rssp.common.entity.User;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.TokenRepository;
import com.csc.rssp.common.repository.UserRepository;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.LocalDateTime;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * AU-009 — auth/login service tests.
 * Verifies user authentication, token generation, and error handling.
 */
class AuthLoginServiceTest {

    private UserRepository userRepository;
    private TokenRepository tokenRepository;
    private PasswordEncoder passwordEncoder;
    private AuthLoginService service;

    @BeforeEach
    void setUp() throws Exception {
        userRepository = mock(UserRepository.class);
        tokenRepository = mock(TokenRepository.class);
        passwordEncoder = new BCryptPasswordEncoder(12);

        // Generate RSA key pair for JWT signing
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048, new SecureRandom());
        KeyPair keyPair = generator.generateKeyPair();

        RSAKey rsaKey = new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
                .privateKey((RSAPrivateKey) keyPair.getPrivate())
                .keyID(UUID.randomUUID().toString())
                .build();
        JWKSource<SecurityContext> jwkSource = new ImmutableJWKSet<>(new JWKSet(rsaKey));

        service = new AuthLoginService(userRepository, tokenRepository, passwordEncoder, jwkSource);
    }

    @Test
    @DisplayName("AU-009: Successful login returns access_token and refresh_token")
    void shouldLoginSuccessfully() {
        User user = createUser("testuser", "password123", true, false);
        when(userRepository.findByUserId("testuser")).thenReturn(Optional.of(user));

        // rememberMe=true so that refresh_token is also issued
        LoginResponse response = service.login("testuser", "password123", true);

        assertNotNull(response.accessToken());
        assertNotNull(response.refreshToken());
        assertEquals("Bearer", response.tokenType());
        assertEquals(3600L, response.expiresIn());
        assertEquals("service", response.scope());

        // Verify failed attempts reset
        verify(userRepository).resetFailedAttempts(user.getId());
        // Verify tokens persisted: refresh_token + access_token = 2 saves
        verify(tokenRepository, times(2)).save(any());
    }

    @Test
    @DisplayName("AU-009: Login by email also works")
    void shouldLoginByEmail() {
        User user = createUser("testuser", "password123", true, false);
        when(userRepository.findByUserId("test@example.com")).thenReturn(Optional.empty());
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(user));

        LoginResponse response = service.login("test@example.com", "password123", false);
        assertNotNull(response.accessToken());
    }

    @Test
    @DisplayName("AU-009: Invalid password throws unauthorized")
    void shouldRejectInvalidPassword() {
        User user = createUser("testuser", "correctpassword", true, false);
        when(userRepository.findByUserId("testuser")).thenReturn(Optional.of(user));

        CscException ex = assertThrows(CscException.class,
                () -> service.login("testuser", "wrongpassword", false));
        // Per CSC V2.2 spec update: invalid password returns authentication_error (HTTP 400)
        assertEquals("authentication_error", ex.getErrorCode());

        // Verify failed attempts incremented
        verify(userRepository).incrementFailedAttempts(user.getId());
    }

    @Test
    @DisplayName("AU-009: Unknown user throws unauthorized")
    void shouldRejectUnknownUser() {
        when(userRepository.findByUserId("unknown")).thenReturn(Optional.empty());
        when(userRepository.findByEmail("unknown")).thenReturn(Optional.empty());

        CscException ex = assertThrows(CscException.class,
                () -> service.login("unknown", "password", false));
        // Per CSC V2.2 spec update: unknown user returns authentication_error (HTTP 400)
        assertEquals("authentication_error", ex.getErrorCode());
    }

    @Test
    @DisplayName("AU-009: Locked account throws access_denied")
    void shouldRejectLockedAccount() {
        User user = createUser("locked", "password123", true, true);
        user.setLockedUntil(LocalDateTime.now().plusHours(1)); // Still locked
        when(userRepository.findByUserId("locked")).thenReturn(Optional.of(user));

        CscException ex = assertThrows(CscException.class,
                () -> service.login("locked", "password123", false));
        assertEquals("access_denied", ex.getErrorCode());
        assertTrue(ex.getMessage().contains("locked"));
    }

    @Test
    @DisplayName("AU-009: Expired lock allows login after reset")
    void shouldAllowLoginAfterLockExpiry() {
        User user = createUser("unlocked", "password123", true, true);
        user.setLockedUntil(LocalDateTime.now().minusHours(1)); // Lock expired
        when(userRepository.findByUserId("unlocked")).thenReturn(Optional.of(user));

        LoginResponse response = service.login("unlocked", "password123", false);
        assertNotNull(response.accessToken());

        // Verify lock was reset (called twice: once for expired lock reset, once after successful auth)
        verify(userRepository, times(2)).resetFailedAttempts(user.getId());
    }

    @Test
    @DisplayName("AU-009: Disabled account throws access_denied")
    void shouldRejectDisabledAccount() {
        User user = createUser("disabled", "password123", false, false);
        when(userRepository.findByUserId("disabled")).thenReturn(Optional.of(user));

        CscException ex = assertThrows(CscException.class,
                () -> service.login("disabled", "password123", false));
        assertEquals("access_denied", ex.getErrorCode());
        assertTrue(ex.getMessage().contains("disabled"));
    }

    @Test
    @DisplayName("AU-009: JWT access_token has correct structure")
    void shouldGenerateValidJwt() {
        User user = createUser("jwtuser", "password123", true, false);
        when(userRepository.findByUserId("jwtuser")).thenReturn(Optional.of(user));

        LoginResponse response = service.login("jwtuser", "password123", false);

        // JWT should have 3 parts separated by dots
        String[] parts = response.accessToken().split("\\.");
        assertEquals(3, parts.length, "JWT should have header.payload.signature");
    }

    private User createUser(String userId, String rawPassword, boolean enabled, boolean locked) {
        User user = new User();
        user.setId(1L);
        user.setUserId(userId);
        user.setEmail(userId + "@example.com");
        user.setPasswordHash(passwordEncoder.encode(rawPassword));
        user.setEnabled(enabled);
        user.setLocked(locked);
        user.setFailedAttempts(0);
        return user;
    }
}
