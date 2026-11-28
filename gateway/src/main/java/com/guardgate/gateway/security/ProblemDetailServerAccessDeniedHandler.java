package com.guardgate.gateway.security;

import com.guardgate.gateway.ratelimit.BlockedRequestMetrics;
import com.guardgate.gateway.ratelimit.BlockReason;
import com.guardgate.gateway.web.ProblemResponses;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.server.authorization.ServerAccessDeniedHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

@Component
public class ProblemDetailServerAccessDeniedHandler implements ServerAccessDeniedHandler {

    private final BlockedRequestMetrics metrics;

    public ProblemDetailServerAccessDeniedHandler(BlockedRequestMetrics metrics) {
        this.metrics = metrics;
    }

    @Override
    public Mono<Void> handle(ServerWebExchange exchange, AccessDeniedException denied) {
        metrics.increment(BlockReason.FORBIDDEN);
        return ProblemResponses.write(exchange, HttpStatus.FORBIDDEN,
                "You do not have permission to access this resource");
    }
}
