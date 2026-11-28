package com.guardgate.gateway.ratelimit;

import java.util.Locale;

/** Tập giá trị CỐ ĐỊNH cho label {@code reason} của {@code guardgate_gateway_blocked_requests_total} (D24). */
public enum BlockReason {
    RATE_LIMIT_IP, RATE_LIMIT_AUTH_IP, RATE_LIMIT_USER, UNAUTHENTICATED, FORBIDDEN, BODY_TOO_LARGE;

    public String tag() {
        return name().toLowerCase(Locale.ROOT);
    }
}
