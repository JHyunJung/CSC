package com.csc.rssp.common.repository;

import com.csc.rssp.common.entity.SadToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.Optional;

@Repository
public interface SadTokenRepository extends JpaRepository<SadToken, Long> {

    Optional<SadToken> findBySadHash(String sadHash);

    @Modifying
    @Query("UPDATE SadToken s SET s.numSignatures = s.numSignatures - 1, " +
           "s.used = CASE WHEN s.numSignatures - 1 <= 0 THEN true ELSE false END " +
           "WHERE s.id = :id AND s.numSignatures > 0")
    int consumeSignature(@Param("id") Long id);

    @Modifying
    @Query("UPDATE SadToken s SET s.revoked = true WHERE s.credential.credentialId = :credentialId " +
           "AND s.used = false AND s.revoked = false")
    void revokeAllForCredential(@Param("credentialId") String credentialId);

    @Modifying
    @Query("DELETE FROM SadToken s WHERE s.expiresAt < :before")
    void deleteExpiredSadTokens(@Param("before") LocalDateTime before);
}
