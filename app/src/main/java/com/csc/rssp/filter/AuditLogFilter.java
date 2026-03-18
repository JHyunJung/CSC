package com.csc.rssp.filter;

import com.csc.rssp.audit.AuditLogService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * INF-006: Audit logging filter.
 * Logs all requests to /csc/v2/** to the audit_log table.
 * Runs AFTER RateLimitFilter (lower order number = higher priority).
 * Extracts userId from SecurityContext; falls back to "anonymous".
 * Does NOT log sensitive request/response bodies.
 */
@Slf4j
@RequiredArgsConstructor
public class AuditLogFilter extends OncePerRequestFilter {

    private static final String CSC_PATH_PREFIX = "/csc/v2/";

    private final AuditLogService auditLogService;

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith(CSC_PATH_PREFIX);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        long startTime = System.currentTimeMillis();

        try {
            filterChain.doFilter(request, response);
        } finally {
            int statusCode = response.getStatus();
            int durationMs = (int) (System.currentTimeMillis() - startTime);
            String result = statusCode < 400 ? "SUCCESS" : "ERROR";
            String errorCode = statusCode >= 400 ? String.valueOf(statusCode) : null;

            Long userId = resolveUserId();
            String ipAddress = resolveClientIp(request);
            String userAgent = request.getHeader("User-Agent");

            auditLogService.logRequest(
                    userId,
                    request.getMethod(),
                    request.getRequestURI(),
                    result,
                    errorCode,
                    ipAddress,
                    userAgent,
                    durationMs
            );
        }
    }

    /**
     * Extract numeric userId from SecurityContext if authenticated.
     * Returns null for unauthenticated (anonymous) requests.
     */
    private Long resolveUserId() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || "anonymousUser".equals(auth.getPrincipal())) {
            return null;
        }
        // Principal name is expected to be the numeric user ID string (set by auth module)
        try {
            return Long.parseLong(auth.getName());
        } catch (NumberFormatException ex) {
            // Principal is a username string — user ID not directly available in this context
            log.debug("Non-numeric principal for audit: {}", auth.getName());
            return null;
        }
    }

    private String resolveClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}
