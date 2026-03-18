package com.csc.rssp.common.repository;

import com.csc.rssp.common.entity.Token;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.Optional;

@Repository
public interface TokenRepository extends JpaRepository<Token, Long> {

    Optional<Token> findByTokenHash(String tokenHash);

    @Modifying
    @Query("UPDATE Token t SET t.revoked = true, t.revokedAt = :now WHERE t.user.id = :userId AND t.revoked = false")
    void revokeAllForUser(@Param("userId") Long userId, @Param("now") LocalDateTime now);

    @Modifying
    @Query("UPDATE Token t SET t.revoked = true, t.revokedAt = :now WHERE t.tokenHash = :hash")
    void revokeByHash(@Param("hash") String hash, @Param("now") LocalDateTime now);

    @Modifying
    @Query("UPDATE Token t SET t.revoked = true, t.revokedAt = :now WHERE t.user.id = :userId AND t.tokenType = :tokenType AND t.revoked = false")
    void revokeByUserAndType(@Param("userId") Long userId, @Param("tokenType") String tokenType, @Param("now") LocalDateTime now);

    @Modifying
    @Query("DELETE FROM Token t WHERE t.expiresAt < :before")
    void deleteExpiredTokens(@Param("before") LocalDateTime before);
}
