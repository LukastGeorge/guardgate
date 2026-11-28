package com.guardgate.gateway.security;

import java.net.InetSocketAddress;
import org.springframework.core.env.Environment;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Khớp các request đi vào CỔNG QUẢN TRỊ (D19), so theo cổng cục bộ với {@code local.management.port}
 * (Spring Boot ghi giá trị thật sau khi web server quản trị khởi động, kể cả khi cổng ngẫu nhiên).
 */
public final class ManagementPortExchangeMatcher implements ServerWebExchangeMatcher {

    private final Environment environment;

    public ManagementPortExchangeMatcher(Environment environment) {
        this.environment = environment;
    }

    @Override
    public Mono<MatchResult> matches(ServerWebExchange exchange) {
        Integer port = environment.getProperty("local.management.port", Integer.class);
        InetSocketAddress local = exchange.getRequest().getLocalAddress();
        boolean onManagementPort = port != null && port > 0 && local != null && local.getPort() == port;
        return onManagementPort ? MatchResult.match() : MatchResult.notMatch();
    }
}
