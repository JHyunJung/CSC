package com.csc.rssp.audit;

import com.csc.rssp.common.entity.AuditLog;
import com.csc.rssp.common.repository.AuditLogRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;

/**
 * INF-006: Audit log service. Persists audit records asynchronously to avoid
 * adding latency to request processing. Uses a dedicated thread pool (see AsyncConfig).
 * IMPORTANT: never log sensitive data — passwords, keys, SAD/token values.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuditLogService {

    private static final int MAX_REQUEST_PATH_LENGTH = 500;
    private static final int MAX_CLIENT_IP_LENGTH = 45;
    private static final int MAX_API_METHOD_LENGTH = 100;

    private final AuditLogRepository auditLogRepository;

    /**
     * Asynchronously save an audit record.
     *
     * @param userId      numeric user ID from SecurityContext (null for anonymous)
     * @param httpMethod  HTTP method (GET, POST, ...)
     * @param endpoint    request URI path
     * @param result      "SUCCESS" or "ERROR"
     * @param errorCode   CSC error code when result is ERROR, null otherwise
     * @param ipAddress   client IP address
     * @param userAgent   User-Agent header value
     * @param durationMs  request processing time in milliseconds
     */
    @Async("auditLogExecutor")
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void logRequest(Long userId,
                           String httpMethod,
                           String endpoint,
                           String result,
                           String errorCode,
                           String ipAddress,
                           String userAgent,
                           Integer durationMs) {
        try {
            AuditLog entry = new AuditLog();
            entry.setEventTime(LocalDateTime.now());
            entry.setUserId(userId);
            entry.setApiMethod(deriveApiMethod(endpoint));
            entry.setHttpMethod(httpMethod);
            entry.setRequestPath(truncate(endpoint, MAX_REQUEST_PATH_LENGTH));
            entry.setResult(result);
            entry.setErrorCode(errorCode);
            entry.setClientIp(truncate(ipAddress, MAX_CLIENT_IP_LENGTH));
            entry.setUserAgent(truncate(userAgent, MAX_REQUEST_PATH_LENGTH));
            entry.setDurationMs(durationMs);
            auditLogRepository.save(entry);
        } catch (Exception ex) {
            // Audit failures must not break the request — log and continue
            log.error("INF-006: Failed to persist audit log entry for endpoint={}: {}", endpoint, ex.getMessage());
        }
    }

    /**
     * Derive a short API method name from the request URI.
     * E.g. "/csc/v2/credentials/authorize" -> "credentials/authorize"
     */
    private String deriveApiMethod(String path) {
        if (path == null) {
            return "unknown";
        }
        // Strip leading /csc/v2/ prefix if present
        String stripped = path.startsWith("/csc/v2/") ? path.substring("/csc/v2/".length()) : path;
        // Remove any trailing query string (should already be stripped, but be safe)
        int query = stripped.indexOf('?');
        if (query >= 0) {
            stripped = stripped.substring(0, query);
        }
        return truncate(stripped, MAX_API_METHOD_LENGTH);
    }

    private String truncate(String value, int maxLength) {
        if (value == null) {
            return null;
        }
        return value.length() <= maxLength ? value : value.substring(0, maxLength);
    }
}
