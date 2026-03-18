package com.csc.rssp.common.entity;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * JPA entity for the sad_tokens table.
 * Signature Activation Data (SAD) — core of credentials/authorize flow.
 */
@Entity
@Table(name = "sad_tokens")
@Getter
@Setter
@NoArgsConstructor
public class SadToken {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "sad_value", nullable = false, length = 512)
    private String sadValue;

    @Column(name = "sad_hash", nullable = false, length = 64)
    private String sadHash;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "credential_id", nullable = false)
    private Credential credential;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "num_signatures", nullable = false)
    private int numSignatures;

    @Column(name = "total_signatures", nullable = false)
    private int totalSignatures;

    @Column(name = "hash_algorithm_oid", length = 100)
    private String hashAlgorithmOid;

    @Column(name = "bound_hashes", columnDefinition = "TEXT")
    private String boundHashesJson;  // JSON array; null for SCAL1

    @Column(name = "scal_level", nullable = false)
    private int scalLevel = 1;

    @Column(name = "issued_at", nullable = false, updatable = false)
    private LocalDateTime issuedAt;

    @Column(name = "expires_at", nullable = false)
    private LocalDateTime expiresAt;

    @Column(name = "used", nullable = false)
    private boolean used = false;

    @Column(name = "revoked", nullable = false)
    private boolean revoked = false;

    @PrePersist
    protected void onCreate() {
        issuedAt = LocalDateTime.now();
    }

    public boolean isExpired() {
        return LocalDateTime.now().isAfter(expiresAt);
    }

    public boolean isValid() {
        return !used && !revoked && !isExpired() && numSignatures > 0;
    }

    /**
     * Consume one signature from this SAD. Marks as used when counter reaches 0.
     * Returns true if consumption succeeded.
     */
    public boolean consumeSignature() {
        if (!isValid()) {
            return false;
        }
        numSignatures--;
        if (numSignatures == 0) {
            used = true;
        }
        return true;
    }
}
