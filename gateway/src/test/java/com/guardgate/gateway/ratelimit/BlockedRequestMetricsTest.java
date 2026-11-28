package com.guardgate.gateway.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class BlockedRequestMetricsTest {

    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final BlockedRequestMetrics metrics = new BlockedRequestMetrics(registry);

    /** D24: mọi lý do có sẵn ở 0 ngay khi khởi động. */
    @Test
    void allReasonsExistAtZero() {
        assertThat(registry.get(BlockedRequestMetrics.METRIC).counters()).hasSize(BlockReason.values().length);
        for (String reason : new String[] {"rate_limit_ip", "rate_limit_auth_ip", "rate_limit_user",
                "unauthenticated", "forbidden", "body_too_large"}) {
            assertThat(count(reason)).as(reason).isZero();
        }
    }

    @Test
    void incrementsOnlyTheGivenReason() {
        metrics.increment(BlockReason.FORBIDDEN);
        assertThat(count("forbidden")).isEqualTo(1.0);
        assertThat(count("unauthenticated")).isZero();
    }

    @Test
    void rateLimitPoliciesMapToTheirReasons() {
        assertThat(Arrays.stream(RateLimitPolicy.values()).map(p -> p.blockReason().tag()))
                .containsExactlyInAnyOrder("rate_limit_auth_ip", "rate_limit_ip", "rate_limit_user");
    }

    private double count(String reason) {
        return registry.get(BlockedRequestMetrics.METRIC).tag("reason", reason).counter().count();
    }
}
