package com.guardgate.gateway.ratelimit;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import java.util.EnumMap;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * Prometheus: {@code guardgate_gateway_blocked_requests_total{reason}}, request bị gateway từ chối trước khi tới
 * service. D24: mọi lý do được đăng ký sẵn ở 0 lúc khởi động; label chỉ lấy từ {@link BlockReason}.
 */
@Component
public class BlockedRequestMetrics {

    public static final String METRIC = "guardgate.gateway.blocked.requests";

    private final Map<BlockReason, Counter> counters = new EnumMap<>(BlockReason.class);

    public BlockedRequestMetrics(MeterRegistry registry) {
        for (BlockReason reason : BlockReason.values()) {
            counters.put(reason, Counter.builder(METRIC)
                    .description("Requests rejected by the gateway before reaching a service")
                    .tag("reason", reason.tag())
                    .register(registry));
        }
    }

    public void increment(BlockReason reason) {
        counters.get(reason).increment();
    }
}
