package com.auth.backend.filter;

import io.github.bucket4j.*;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import java.io.IOException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/*
 * Token bucket algorithm: each IP gets N tokens, each request costs 1 token.
 * Empty bucket → 429 Too Many Requests.
 *
 * Production note: Replace ConcurrentHashMap with Redis (Bucket4j has Redis support).
 * ConcurrentHashMap is per-instance and grows unbounded.
 */
@Component
@Slf4j
public class RateLimitingFilter extends OncePerRequestFilter {

    @Value("${app.rate-limit.capacity:10}") private int capacity;
    @Value("${app.rate-limit.refill-tokens:10}") private int refillTokens;
    @Value("${app.rate-limit.refill-seconds:60}") private int refillSeconds;

    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res,
                                    FilterChain chain) throws ServletException, IOException {
        String path = req.getServletPath();
        if (!isRateLimited(path)) { chain.doFilter(req, res); return; }

        Bucket bucket = buckets.computeIfAbsent(getClientIp(req), ip ->
                Bucket.builder().addLimit(
                        Bandwidth.classic(capacity, Refill.greedy(refillTokens, Duration.ofSeconds(refillSeconds)))
                ).build()
        );

        if (bucket.tryConsume(1)) {
            res.addHeader("X-Rate-Limit-Remaining", String.valueOf(bucket.getAvailableTokens()));
            chain.doFilter(req, res);
        } else {
            log.warn("Rate limit exceeded for IP: {}", getClientIp(req));
            res.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            res.setContentType("application/json");
            res.addHeader("Retry-After", String.valueOf(refillSeconds));
            res.getWriter().write("{\"success\":false,\"message\":\"Too many requests. Try again later.\"}");
        }
    }

    private String getClientIp(HttpServletRequest req) {
        String xff = req.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) return xff.split(",")[0].trim();
        return req.getRemoteAddr();
    }

    private boolean isRateLimited(String path) {
        return path.startsWith("/api/auth/login") || path.startsWith("/api/auth/signup") ||
                path.startsWith("/api/auth/forgot-password") || path.startsWith("/api/auth/reset-password");
    }
}