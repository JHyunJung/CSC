package com.csc.rssp.filter;

import com.csc.rssp.config.RateLimitProperties;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.ConsumptionProbe;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * INF-005: IP-based rate limiting filter using Bucket4j.
 * Applied only to /csc/v2/ paths. Actuator, Swagger, and other paths are excluded.
 * Returns HTTP 429 with CSC error format on limit exceeded.
 *
 * Buckets are evicted after 10 minutes of inactivity to prevent memory leaks.
 */
@Slf4j
public class RateLimitFilter extends OncePerRequestFilter {

    private static final String CSC_PATH_PREFIX = "/csc/v2/";
    private static final String HEADER_RATE_LIMIT = "X-RateLimit-Limit";
    private static final String HEADER_RATE_REMAINING = "X-RateLimit-Remaining";
    private static final String HEADER_RATE_RESET = "X-RateLimit-Reset";
    private static final String HEADER_RETRY_AFTER = "Retry-After";
    private static final long BUCKET_EVICTION_NANOS = Duration.ofMinutes(10).toNanos();
    private static final int EVICTION_CHECK_INTERVAL = 100; // check every N requests

    private final RateLimitProperties properties;
    private final ObjectMapper objectMapper;
    private final ConcurrentHashMap<String, BucketEntry> buckets = new ConcurrentHashMap<>();
    private final AtomicLong requestCounter = new AtomicLong(0);

    public RateLimitFilter(RateLimitProperties properties, ObjectMapper objectMapper) {
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    private record BucketEntry(Bucket bucket, long lastAccessNanos) {
        BucketEntry touch() {
            return new BucketEntry(bucket, System.nanoTime());
        }
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // Only apply rate limiting to CSC API paths
        String path = request.getRequestURI();
        return !path.startsWith(CSC_PATH_PREFIX);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        if (!properties.enabled()) {
            filterChain.doFilter(request, response);
            return;
        }

        String clientIp = resolveClientIp(request);

        // Periodic eviction of stale buckets
        if (requestCounter.incrementAndGet() % EVICTION_CHECK_INTERVAL == 0) {
            evictStaleBuckets();
        }

        BucketEntry entry = buckets.compute(clientIp, (ip, existing) -> {
            if (existing == null) {
                return new BucketEntry(createBucket(ip), System.nanoTime());
            }
            return existing.touch();
        });
        Bucket bucket = entry.bucket();

        ConsumptionProbe probe = bucket.tryConsumeAndReturnRemaining(1);
        long limit = properties.requestsPerMinute();

        if (probe.isConsumed()) {
            long remaining = probe.getRemainingTokens();
            long resetEpochSeconds = System.currentTimeMillis() / 1000L
                    + TimeUnit.NANOSECONDS.toSeconds(probe.getNanosToWaitForRefill());

            response.setHeader(HEADER_RATE_LIMIT, String.valueOf(limit));
            response.setHeader(HEADER_RATE_REMAINING, String.valueOf(remaining));
            response.setHeader(HEADER_RATE_RESET, String.valueOf(resetEpochSeconds));

            filterChain.doFilter(request, response);
        } else {
            long retryAfterSeconds = TimeUnit.NANOSECONDS.toSeconds(probe.getNanosToWaitForRefill()) + 1;

            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.setHeader(HEADER_RATE_LIMIT, String.valueOf(limit));
            response.setHeader(HEADER_RATE_REMAINING, "0");
            response.setHeader(HEADER_RETRY_AFTER, String.valueOf(retryAfterSeconds));

            Map<String, String> errorBody = Map.of(
                    "error", "temporarily_unavailable",
                    "error_description", "Rate limit exceeded. Try again in " + retryAfterSeconds + " second(s)."
            );
            objectMapper.writeValue(response.getWriter(), errorBody);
            log.warn("Rate limit exceeded: ip={}, retryAfter={}s", clientIp, retryAfterSeconds);
        }
    }

    private Bucket createBucket(String clientIp) {
        Bandwidth limit = Bandwidth.builder()
                .capacity(properties.requestsPerMinute())
                .refillGreedy(properties.requestsPerMinute(), Duration.ofMinutes(1))
                .build();
        return Bucket.builder().addLimit(limit).build();
    }

    private void evictStaleBuckets() {
        long now = System.nanoTime();
        int sizeBefore = buckets.size();
        buckets.entrySet().removeIf(e ->
                (now - e.getValue().lastAccessNanos()) > BUCKET_EVICTION_NANOS);
        int evicted = sizeBefore - buckets.size();
        if (evicted > 0) {
            log.debug("Evicted {} stale rate limit buckets", evicted);
        }
    }

    private String resolveClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            // Use the first IP in the chain (original client)
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}
