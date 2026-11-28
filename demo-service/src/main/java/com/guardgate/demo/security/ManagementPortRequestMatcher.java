package com.guardgate.demo.security;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.core.env.Environment;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * Khớp các request đi vào CỔNG QUẢN TRỊ (D19). Spring Boot ghi cổng thật vào {@code local.management.port}
 * sau khi web server quản trị khởi động, nên so sánh theo cổng cục bộ của request là chính xác kể cả khi cổng
 * được chọn ngẫu nhiên. Chưa có cổng quản trị riêng (property chưa có) => không khớp request nào.
 */
public final class ManagementPortRequestMatcher implements RequestMatcher {

    private final Environment environment;

    public ManagementPortRequestMatcher(Environment environment) {
        this.environment = environment;
    }

    @Override
    public boolean matches(HttpServletRequest request) {
        Integer port = environment.getProperty("local.management.port", Integer.class);
        return port != null && port > 0 && request.getLocalPort() == port;
    }
}
