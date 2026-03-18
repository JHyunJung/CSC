package com.csc.rssp.common.repository;

import com.csc.rssp.common.entity.AuditLog;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;

@Repository
public interface AuditLogRepository extends JpaRepository<AuditLog, Long> {

    Page<AuditLog> findByUserId(Long userId, Pageable pageable);

    Page<AuditLog> findByApiMethod(String apiMethod, Pageable pageable);

    @Modifying
    @Query("DELETE FROM AuditLog a WHERE a.eventTime < :before")
    void deleteOlderThan(@Param("before") LocalDateTime before);
}
