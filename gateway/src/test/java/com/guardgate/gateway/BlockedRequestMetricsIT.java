package com.guardgate.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import com.guardgate.gateway.ratelimit.BlockedRequestMetrics;
import com.guardgate.gateway.security.ReactiveAccessTokenDenylist;
import com.guardgate.gateway.support.AbstractGatewayIT;
import io.micrometer.core.instrument.MeterRegistry;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import reactor.core.publisher.Flux;

/** Mỗi loại request bị gateway chặn (trước khi tới service) tăng đúng counter theo lý do. */
class BlockedRequestMetricsIT extends AbstractGatewayIT {

    @Autowired
    private MeterRegistry registry;

    @Test
    void missingTokenCountsAsUnauthenticated() {
        double before = blocked("unauthenticated");
        client.get().uri("/api/users/me").exchange().expectStatus().isUnauthorized();
        assertThat(blocked("unauthenticated")).isEqualTo(before + 1);
    }

    @Test
    void revokedTokenCountsAsUnauthenticated() {
        String jti = "revoked-" + UUID.randomUUID();
        redis.opsForValue().set(ReactiveAccessTokenDenylist.KEY_PREFIX + jti, "1", Duration.ofMinutes(5)).block();
        double before = blocked("unauthenticated");

        client.get().uri("/api/users/me")
                .header(HttpHeaders.AUTHORIZATION, bearer(JWT.token(claims -> claims.jwtID(jti)))).exchange()
                .expectStatus().isUnauthorized();

        assertThat(blocked("unauthenticated")).isEqualTo(before + 1);
    }

    @Test
    void userOnAdminRouteCountsAsForbidden() {
        double before = blocked("forbidden");
        client.get().uri("/api/demo/admin")
                .header(HttpHeaders.AUTHORIZATION, bearer(JWT.token("user-1", List.of("USER")))).exchange()
                .expectStatus().isForbidden();
        assertThat(blocked("forbidden")).isEqualTo(before + 1);
    }

    @Test
    void oversizedBodiesCountAsBodyTooLarge() {
        double before = blocked("body_too_large");

        client.post().uri("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .bodyValue(new byte[2 * 1024 * 1024]).exchange()
                .expectStatus().isEqualTo(413);
        client.post().uri("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                .body(Flux.range(0, 32).map(i -> new byte[64 * 1024]), byte[].class).exchange()
                .expectStatus().isEqualTo(413);

        assertThat(blocked("body_too_large")).isEqualTo(before + 2);
    }

    private double blocked(String reason) {
        return registry.get(BlockedRequestMetrics.METRIC).tag("reason", reason).counter().count();
    }
}
