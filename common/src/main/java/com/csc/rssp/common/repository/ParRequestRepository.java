package com.csc.rssp.common.repository;

import com.csc.rssp.common.entity.ParRequest;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.Optional;

@Repository
public interface ParRequestRepository extends JpaRepository<ParRequest, Long> {

    Optional<ParRequest> findByRequestUri(String requestUri);

    @Modifying
    @Query("DELETE FROM ParRequest p WHERE p.expiresAt < :before")
    void deleteExpiredRequests(@Param("before") LocalDateTime before);
}
