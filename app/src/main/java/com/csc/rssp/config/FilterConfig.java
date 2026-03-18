package com.csc.rssp.config;

import com.csc.rssp.audit.AuditLogService;
import com.csc.rssp.filter.AuditLogFilter;
import com.csc.rssp.filter.RateLimitFilter;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;

/**
 * INF-005 + INF-006: Register servlet filters with explicit ordering.
 * Filter order (lower number = higher priority / runs first):
 *   1. RateLimitFilter  — reject over-limit requests before any processing
 *   2. AuditLogFilter   — log all requests that pass rate limiting
 */
@Configuration
public class FilterConfig {

    /**
     * INF-005: Rate limit filter — runs first (order 1).
     * Applied only to /csc/v2/** via shouldNotFilter() in the filter itself.
     */
    @Bean
    public FilterRegistrationBean<RateLimitFilter> rateLimitFilterRegistration(
            RateLimitProperties properties,
            ObjectMapper objectMapper) {

        FilterRegistrationBean<RateLimitFilter> registration = new FilterRegistrationBean<>();
        registration.setFilter(new RateLimitFilter(properties, objectMapper));
        registration.addUrlPatterns("/csc/v2/*");
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 1);
        registration.setName("rateLimitFilter");
        return registration;
    }

    /**
     * INF-006: Audit log filter — runs second (order 2), after rate limiting.
     * Applied only to /csc/v2/** via shouldNotFilter() in the filter itself.
     */
    @Bean
    public FilterRegistrationBean<AuditLogFilter> auditLogFilterRegistration(
            AuditLogService auditLogService) {

        FilterRegistrationBean<AuditLogFilter> registration = new FilterRegistrationBean<>();
        registration.setFilter(new AuditLogFilter(auditLogService));
        registration.addUrlPatterns("/csc/v2/*");
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 2);
        registration.setName("auditLogFilter");
        return registration;
    }
}
