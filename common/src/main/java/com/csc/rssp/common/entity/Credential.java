package com.csc.rssp.common.entity;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * JPA entity for the credentials table.
 */
@Entity
@Table(name = "credentials")
@Getter
@Setter
@NoArgsConstructor
public class Credential {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "credential_id", nullable = false, unique = true, length = 255)
    private String credentialId;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "description", length = 500)
    private String description;

    @Column(name = "signature_qualifier", length = 100)
    private String signatureQualifier;

    @Column(name = "key_status", nullable = false, length = 20)
    private String keyStatus = "enabled";

    @Column(name = "key_algorithm", nullable = false, length = 20)
    private String keyAlgorithm;

    @Column(name = "key_length")
    private Integer keyLength;

    @Column(name = "key_curve", length = 20)
    private String keyCurve;

    @Column(name = "auth_mode", nullable = false, length = 20)
    private String authMode = "explicit";

    @Column(name = "auth_expression", length = 255)
    private String authExpression;

    @Column(name = "multisign", nullable = false)
    private int multisign = 1;

    @Column(name = "lang", length = 10)
    private String lang;

    /**
     * BCrypt-hashed PIN for explicit authorization (CR-007).
     * Never store or log the plaintext PIN.
     */
    @Column(name = "pin_hash", length = 255)
    private String pinHash;

    @Column(name = "pin_failed_attempts", nullable = false)
    private int pinFailedAttempts = 0;

    @Column(name = "pin_locked_until")
    private LocalDateTime pinLockedUntil;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    @OneToMany(mappedBy = "credential", cascade = CascadeType.ALL, fetch = FetchType.LAZY)
    @OrderBy("certOrder ASC")
    private List<Certificate> certificates = new ArrayList<>();

    @OneToOne(mappedBy = "credential", cascade = CascadeType.ALL, fetch = FetchType.LAZY)
    private KeyStore keyStore;

    @PrePersist
    protected void onCreate() {
        createdAt = LocalDateTime.now();
        updatedAt = LocalDateTime.now();
    }

    @PreUpdate
    protected void onUpdate() {
        updatedAt = LocalDateTime.now();
    }
}
