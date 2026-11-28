package com.guardgate.gateway.ratelimit;

public enum RateLimitPolicy {
    /** POST /api/auth/{login,register,refresh} theo IP: chặt nhất, chống brute-force/credential stuffing. */
    AUTH_IP("auth-ip", BlockReason.RATE_LIMIT_AUTH_IP),
    /** Mọi request theo IP: chống flood. */
    IP("ip", BlockReason.RATE_LIMIT_IP),
    /** Request đã xác thực theo user (sub): chống một tài khoản bị lạm dụng từ nhiều IP. */
    USER("user", BlockReason.RATE_LIMIT_USER);

    private final String id;
    private final BlockReason blockReason;

    RateLimitPolicy(String id, BlockReason blockReason) {
        this.id = id;
        this.blockReason = blockReason;
    }

    public String id() {
        return id;
    }

    public BlockReason blockReason() {
        return blockReason;
    }
}
