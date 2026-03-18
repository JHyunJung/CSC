package com.csc.rssp.security;

import com.csc.rssp.config.RateLimitProperties;
import com.csc.rssp.filter.RateLimitFilter;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * QA-007 — Rate limiting filter tests.
 * Verifies that:
 *   - Rate limit applies to /csc/v2/ paths
 *   - Rate limit does NOT apply to /actuator/ paths
 *   - When limit is exceeded, HTTP 429 is returned with correct error format
 */
@ExtendWith(MockitoExtension.class)
@DisplayName("Rate Limit Security Tests (QA-007)")
class RateLimitTest {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    @Test
    @DisplayName("RateLimitFilter applies to /csc/v2/ paths (shouldNotFilter returns false)")
    void rateLimitFilter_appliesTo_cscV2Paths() throws Exception {
        RateLimitProperties props = new RateLimitProperties(true, 60);
        RateLimitFilter filter = new RateLimitFilter(props, OBJECT_MAPPER);

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRequestURI("/csc/v2/credentials/list");

        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        // shouldNotFilter returns false for /csc/v2/ paths → filter IS applied
        filter.doFilter(request, response, chain);

        // First request passes through (not rate limited yet)
        assertThat(response.getStatus()).isNotEqualTo(429);
        assertThat(response.getHeader("X-RateLimit-Limit")).isEqualTo("60");
    }

    @Test
    @DisplayName("RateLimitFilter does NOT apply to /actuator/ paths")
    void rateLimitFilter_doesNotApplyTo_actuator() throws Exception {
        RateLimitProperties props = new RateLimitProperties(true, 1); // very low limit
        RateLimitFilter filter = new RateLimitFilter(props, OBJECT_MAPPER);

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRequestURI("/actuator/health");

        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        // Actuator path is excluded — filter chain passes through without 429
        assertThat(response.getStatus()).isNotEqualTo(429);
        // No rate limit headers on excluded paths
        assertThat(response.getHeader("X-RateLimit-Limit")).isNull();
    }

    @Test
    @DisplayName("RateLimitFilter does NOT apply to /swagger-ui/ paths")
    void rateLimitFilter_doesNotApplyTo_swaggerUi() throws Exception {
        RateLimitProperties props = new RateLimitProperties(true, 1);
        RateLimitFilter filter = new RateLimitFilter(props, OBJECT_MAPPER);

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRequestURI("/swagger-ui/index.html");

        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertThat(response.getStatus()).isNotEqualTo(429);
        assertThat(response.getHeader("X-RateLimit-Limit")).isNull();
    }

    @Test
    @DisplayName("Exceeding rate limit returns HTTP 429 with CSC error format")
    void exceedingRateLimit_returns429() throws Exception {
        // Set very low limit: 1 request per minute
        RateLimitProperties props = new RateLimitProperties(true, 1);
        RateLimitFilter filter = new RateLimitFilter(props, OBJECT_MAPPER);

        // First request — should succeed
        MockHttpServletRequest req1 = new MockHttpServletRequest();
        req1.setRequestURI("/csc/v2/credentials/list");
        req1.setRemoteAddr("192.168.1.100");

        MockHttpServletResponse resp1 = new MockHttpServletResponse();
        filter.doFilter(req1, resp1, new MockFilterChain());
        assertThat(resp1.getStatus()).isNotEqualTo(429);

        // Second request from same IP — should be rate limited
        MockHttpServletRequest req2 = new MockHttpServletRequest();
        req2.setRequestURI("/csc/v2/credentials/list");
        req2.setRemoteAddr("192.168.1.100"); // same IP

        MockHttpServletResponse resp2 = new MockHttpServletResponse();
        filter.doFilter(req2, resp2, new MockFilterChain());
        assertThat(resp2.getStatus()).isEqualTo(429);

        // Verify CSC error format in response body
        String body = resp2.getContentAsString();
        assertThat(body).contains("\"error\"");
        assertThat(body).contains("temporarily_unavailable");
    }

    @Test
    @DisplayName("Rate limit headers are set on successful request")
    void rateLimitHeaders_setOnSuccessfulRequest() throws Exception {
        RateLimitProperties props = new RateLimitProperties(true, 60);
        RateLimitFilter filter = new RateLimitFilter(props, OBJECT_MAPPER);

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRequestURI("/csc/v2/info");
        request.setRemoteAddr("10.0.0.1");

        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getHeader("X-RateLimit-Limit")).isEqualTo("60");
        assertThat(response.getHeader("X-RateLimit-Remaining")).isNotNull();
        assertThat(response.getHeader("X-RateLimit-Reset")).isNotNull();
    }

    @Test
    @DisplayName("Rate limit is disabled when properties.enabled=false")
    void rateLimitDisabled_passesThrough() throws Exception {
        RateLimitProperties props = new RateLimitProperties(false, 1); // disabled + limit of 1
        RateLimitFilter filter = new RateLimitFilter(props, OBJECT_MAPPER);

        // Make multiple requests — should all pass when disabled
        for (int i = 0; i < 5; i++) {
            MockHttpServletRequest request = new MockHttpServletRequest();
            request.setRequestURI("/csc/v2/credentials/list");
            request.setRemoteAddr("10.0.0.2");

            MockHttpServletResponse response = new MockHttpServletResponse();
            filter.doFilter(request, response, new MockFilterChain());
            assertThat(response.getStatus()).isNotEqualTo(429);
        }
    }

    @Test
    @DisplayName("X-Forwarded-For header is used for client IP resolution")
    void xForwardedFor_usedForIpResolution() throws Exception {
        RateLimitProperties props = new RateLimitProperties(true, 1);
        RateLimitFilter filter = new RateLimitFilter(props, OBJECT_MAPPER);

        // First request with X-Forwarded-For
        MockHttpServletRequest req1 = new MockHttpServletRequest();
        req1.setRequestURI("/csc/v2/info");
        req1.setRemoteAddr("10.0.0.1");
        req1.addHeader("X-Forwarded-For", "1.2.3.4, 10.0.0.1");

        MockHttpServletResponse resp1 = new MockHttpServletResponse();
        filter.doFilter(req1, resp1, new MockFilterChain());
        assertThat(resp1.getStatus()).isNotEqualTo(429);

        // Second request with same X-Forwarded-For original IP
        MockHttpServletRequest req2 = new MockHttpServletRequest();
        req2.setRequestURI("/csc/v2/info");
        req2.setRemoteAddr("10.0.0.1");
        req2.addHeader("X-Forwarded-For", "1.2.3.4, 10.0.0.1");

        MockHttpServletResponse resp2 = new MockHttpServletResponse();
        filter.doFilter(req2, resp2, new MockFilterChain());
        // Second request from same original IP (1.2.3.4) should be rate-limited
        assertThat(resp2.getStatus()).isEqualTo(429);
    }

    @Test
    @DisplayName("Different IPs have independent rate limit buckets")
    void differentIps_haveIndependentBuckets() throws Exception {
        RateLimitProperties props = new RateLimitProperties(true, 1);
        RateLimitFilter filter = new RateLimitFilter(props, OBJECT_MAPPER);

        // First IP makes request and exhausts limit
        MockHttpServletRequest req1a = new MockHttpServletRequest();
        req1a.setRequestURI("/csc/v2/info");
        req1a.setRemoteAddr("192.168.1.1");
        filter.doFilter(req1a, new MockHttpServletResponse(), new MockFilterChain());

        MockHttpServletRequest req1b = new MockHttpServletRequest();
        req1b.setRequestURI("/csc/v2/info");
        req1b.setRemoteAddr("192.168.1.1");
        MockHttpServletResponse resp1b = new MockHttpServletResponse();
        filter.doFilter(req1b, resp1b, new MockFilterChain());
        assertThat(resp1b.getStatus()).isEqualTo(429); // IP 1 is rate-limited

        // Second IP still has its own bucket
        MockHttpServletRequest req2 = new MockHttpServletRequest();
        req2.setRequestURI("/csc/v2/info");
        req2.setRemoteAddr("192.168.1.2"); // different IP
        MockHttpServletResponse resp2 = new MockHttpServletResponse();
        filter.doFilter(req2, resp2, new MockFilterChain());
        assertThat(resp2.getStatus()).isNotEqualTo(429); // IP 2 is NOT rate-limited
    }
}
