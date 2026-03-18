package com.csc.rssp.common.entity;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * JPA entity for the par_requests table.
 * Pushed Authorization Requests (PAR, RFC 9126).
 */
@Entity
@Table(name = "par_requests")
@Getter
@Setter
@NoArgsConstructor
public class ParRequest {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "request_uri", nullable = false, unique = true, length = 500)
    private String requestUri;

    @Column(name = "client_id", nullable = false, length = 255)
    private String clientId;

    @Column(name = "user_id")
    private Long userId;

    @Column(name = "params_json", nullable = false, columnDefinition = "TEXT")
    private String paramsJson;

    @Column(name = "expires_at", nullable = false)
    private LocalDateTime expiresAt;

    @Column(name = "used", nullable = false)
    private boolean used = false;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @PrePersist
    protected void onCreate() {
        createdAt = LocalDateTime.now();
    }

    public boolean isExpired() {
        return LocalDateTime.now().isAfter(expiresAt);
    }
}
