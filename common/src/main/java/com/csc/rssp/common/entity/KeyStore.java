package com.csc.rssp.common.entity;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * JPA entity for the key_store table.
 * Stores AES-256-GCM encrypted private keys.
 * Private keys are NEVER stored in plaintext and NEVER logged.
 */
@Entity
@Table(name = "key_store")
@Getter
@Setter
@NoArgsConstructor
public class KeyStore {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @OneToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "credential_id", nullable = false, unique = true)
    private Credential credential;

    @Column(name = "key_algorithm", nullable = false, length = 20)
    private String keyAlgorithm;

    @Column(name = "key_length")
    private Integer keyLength;

    @Column(name = "key_curve", length = 20)
    private String keyCurve;

    @Lob
    @Column(name = "encrypted_key", nullable = false, columnDefinition = "LONGBLOB")
    private byte[] encryptedKey;

    @Column(name = "encryption_iv", nullable = false)
    private byte[] encryptionIv;

    @Column(name = "encryption_tag", nullable = false)
    private byte[] encryptionTag;

    @Column(name = "key_version", nullable = false)
    private int keyVersion = 1;

    @Lob
    @Column(name = "public_key_der", nullable = false, columnDefinition = "BLOB")
    private byte[] publicKeyDer;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @PrePersist
    protected void onCreate() {
        createdAt = LocalDateTime.now();
    }
}
