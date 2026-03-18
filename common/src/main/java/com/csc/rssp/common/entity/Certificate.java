package com.csc.rssp.common.entity;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * JPA entity for the certificates table.
 * Stores X.509 certificates (DER-encoded) bound to credentials.
 */
@Entity
@Table(name = "certificates")
@Getter
@Setter
@NoArgsConstructor
public class Certificate {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "credential_id", nullable = false)
    private Credential credential;

    @Column(name = "cert_order", nullable = false)
    private int certOrder = 0;  // 0=end-entity, 1=intermediate, 2+=root

    @Column(name = "cert_status", nullable = false, length = 20)
    private String certStatus = "valid";

    @Column(name = "serial_number", nullable = false, length = 100)
    private String serialNumber;

    @Column(name = "subject_dn", nullable = false, length = 500)
    private String subjectDn;

    @Column(name = "issuer_dn", nullable = false, length = 500)
    private String issuerDn;

    @Column(name = "valid_from", nullable = false)
    private LocalDateTime validFrom;

    @Column(name = "valid_to", nullable = false)
    private LocalDateTime validTo;

    @Lob
    @Column(name = "cert_der", nullable = false, columnDefinition = "LONGBLOB")
    private byte[] certDer;

    @Column(name = "cert_sha256", nullable = false, length = 64)
    private String certSha256;

    @Column(name = "revocation_reason", length = 50)
    private String revocationReason;

    @Column(name = "revoked_at")
    private LocalDateTime revokedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @PrePersist
    protected void onCreate() {
        createdAt = LocalDateTime.now();
    }
}
