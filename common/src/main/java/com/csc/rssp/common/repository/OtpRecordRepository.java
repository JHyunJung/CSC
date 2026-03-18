package com.csc.rssp.common.repository;

import com.csc.rssp.common.entity.OtpRecord;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.Optional;

@Repository
public interface OtpRecordRepository extends JpaRepository<OtpRecord, Long> {

    /**
     * Find the most recent valid (unused, non-expired) OTP for a credential.
     */
    @Query("SELECT o FROM OtpRecord o WHERE o.credential.credentialId = :credentialId " +
           "AND o.used = false AND o.expiresAt > :now ORDER BY o.issuedAt DESC")
    Optional<OtpRecord> findValidOtpForCredential(
            @Param("credentialId") String credentialId,
            @Param("now") LocalDateTime now);

    @Modifying
    @Query("UPDATE OtpRecord o SET o.used = true, o.usedAt = :now WHERE o.id = :id")
    void markUsed(@Param("id") Long id, @Param("now") LocalDateTime now);

    @Modifying
    @Query("UPDATE OtpRecord o SET o.failedAttempts = o.failedAttempts + 1 WHERE o.id = :id")
    void incrementFailedAttempts(@Param("id") Long id);

    @Modifying
    @Query("DELETE FROM OtpRecord o WHERE o.expiresAt < :before")
    void deleteExpiredOtps(@Param("before") LocalDateTime before);
}
