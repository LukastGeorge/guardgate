package com.guardgate.gateway.config;

import io.micrometer.core.instrument.config.MeterFilter;
import java.util.Set;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Không đếm request của probe (/livez, /readyz) trong http.server.requests (GĐ8). kubelet và Docker gọi probe
 * mỗi vài giây: nếu đếm, chúng làm loãng số request thật và /readyz trả 503 lúc khởi động bị tính là lỗi 5xx.
 */
@Configuration(proxyBeanMethods = false)
public class ProbeMetricsConfig {

    static final Set<String> PROBE_URIS = Set.of("/livez", "/readyz");

    @Bean
    MeterFilter excludeProbesFromHttpMetrics() {
        return MeterFilter.deny(id -> "http.server.requests".equals(id.getName())
                && PROBE_URIS.contains(id.getTag("uri")));
    }
}
