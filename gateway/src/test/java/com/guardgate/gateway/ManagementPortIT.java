package com.guardgate.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import com.guardgate.gateway.support.AbstractGatewayIT;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.autoconfigure.actuate.observability.AutoConfigureObservability;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * D19: actuator chỉ trên cổng quản trị. Cổng app của gateway là cổng hướng Internet: không được phục vụ
 * /actuator/** của chính nó, cũng không được route /actuator/** xuống service phía sau.
 */
// @SpringBootTest mặc định TẮT exporter metric (không có PrometheusMeterRegistry) -> bật lại cho test này
@AutoConfigureObservability(tracing = false)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ManagementPortIT extends AbstractGatewayIT {

    private static final HttpClient HTTP = HttpClient.newHttpClient();

    /**
     * Cổng quản trị phải là một số CỤ THỂ khác cổng app: nếu cả hai cùng là 0 (random), Spring Boot coi là
     * "cùng cổng" (ManagementPortType.SAME) và EndpointRequest không còn phân biệt được cổng quản trị.
     */
    @DynamicPropertySource
    static void managementPort(DynamicPropertyRegistry registry) throws java.io.IOException {
        try (java.net.ServerSocket socket = new java.net.ServerSocket(0)) {
            int free = socket.getLocalPort();
            registry.add("management.server.port", () -> free);
        }
    }

    @LocalManagementPort
    private int managementPort;

    @Test
    void prometheusOnManagementPortNeedsNoToken() throws Exception {
        HttpResponse<String> res = get(managementPort, "/actuator/prometheus");
        assertThat(res.statusCode()).isEqualTo(200);
        assertThat(res.body()).contains("jvm_memory_used_bytes").contains("application=\"gateway\"");
    }

    @Test
    void actuatorIsNotServedOrRoutedOnAppPort() throws Exception {
        for (String path : new String[] {"/actuator/prometheus", "/actuator/health", "/api/actuator/prometheus"}) {
            assertThat(get(port, path).statusCode()).as(path).isNotEqualTo(200);
        }
        assertThat(DOWNSTREAM.getAllServeEvents())
                .noneMatch(e -> e.getRequest().getUrl().contains("actuator"));
    }

    @Test
    void probesOnAppPortRevealNoDetails() throws Exception {
        for (String path : new String[] {"/livez", "/readyz"}) {
            HttpResponse<String> res = get(port, path);
            assertThat(res.statusCode()).as(path).isEqualTo(200);
            assertThat(res.body()).as(path).doesNotContain("components").doesNotContain("details");
        }
    }

    @Test
    void sensitiveEndpointsStayClosed() throws Exception {
        for (String path : new String[] {"/actuator/env", "/actuator/heapdump", "/actuator/gateway/routes"}) {
            assertThat(get(managementPort, path).statusCode()).as(path).isEqualTo(404);
        }
    }

    /** GĐ8: probe (mỗi vài giây) không được làm lệch đếm request và tỉ lệ 5xx (readyz trả 503 lúc khởi động). */
    @Test
    void probesAreNotCountedInHttpMetrics() throws Exception {
        get(port, "/readyz");
        get(port, "/livez");
        get(port, "/api/users/me");

        String scrape = get(managementPort, "/actuator/prometheus").body();
        assertThat(scrape).doesNotContain("uri=\"/readyz\"").doesNotContain("uri=\"/livez\"");
        assertThat(scrape).containsPattern("http_server_requests_seconds_count\\{[^}]*uri=\"[^\"]+\"");
    }

    private static HttpResponse<String> get(int port, String path) throws Exception {
        return HTTP.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }
}
