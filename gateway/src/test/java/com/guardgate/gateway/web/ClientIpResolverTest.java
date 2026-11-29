package com.guardgate.gateway.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetSocketAddress;
import org.junit.jupiter.api.Test;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;

class ClientIpResolverTest {

    @Test
    void withoutTrustedProxiesIgnoresForwardedForHeader() {
        // Review Focus #1: client tự gửi XFF để giả IP
        assertThat(new ClientIpResolver(0).resolve(exchange("10.0.0.5", "1.2.3.4"))).isEqualTo("10.0.0.5");
    }

    @Test
    void withOneTrustedProxyUsesAddressAddedByThatProxy() {
        assertThat(new ClientIpResolver(1).resolve(exchange("10.0.0.5", "1.2.3.4"))).isEqualTo("1.2.3.4");
    }

    @Test
    void withOneTrustedProxyIgnoresValuesSpoofedBeforeTheProxy() {
        // Client gửi "6.6.6.6", ingress nối thêm IP thật "1.2.3.4": chỉ tin phần tử do ingress thêm (bên phải)
        assertThat(new ClientIpResolver(1).resolve(exchange("10.0.0.5", "6.6.6.6, 1.2.3.4"))).isEqualTo("1.2.3.4");
    }

    @Test
    void withTrustedProxyButNoHeaderFallsBackToRemoteAddress() {
        assertThat(new ClientIpResolver(1).resolve(exchange("10.0.0.5", null))).isEqualTo("10.0.0.5");
    }

    // ---- Khoá bucket rate limit (GĐ8) ----

    @Test
    void ipv6ClientsShareA64Bucket() {
        // Một client IPv6 thường được cấp cả /64: đổi 64 bit cuối không được tạo bucket mới
        ClientIpResolver resolver = new ClientIpResolver(0);
        String a = resolver.rateLimitKey(exchange("2001:db8:1:2::1", null));
        String b = resolver.rateLimitKey(exchange("2001:db8:1:2:ffff:abcd:1234:5678", null));
        String otherNetwork = resolver.rateLimitKey(exchange("2001:db8:1:3::1", null));
        assertThat(a).isEqualTo(b).endsWith("/64");
        assertThat(otherNetwork).isNotEqualTo(a);
    }

    @Test
    void ipv4StaysFullAddress() {
        ClientIpResolver resolver = new ClientIpResolver(0);
        assertThat(resolver.rateLimitKey(exchange("10.0.0.5", null))).isEqualTo("10.0.0.5");
        assertThat(resolver.rateLimitKey(exchange("10.0.0.6", null))).isEqualTo("10.0.0.6");
    }

    @Test
    void ipv4MappedIpv6IsTreatedAsIpv4() {
        // ::ffff:1.2.3.4 là một client IPv4; gom theo /64 sẽ nhốt MỌI client IPv4 vào chung một bucket
        assertThat(new ClientIpResolver(0).rateLimitKey(exchange("::ffff:1.2.3.4", null))).isEqualTo("1.2.3.4");
    }

    @Test
    void forwardedIpv6IsAlsoBucketedPer64() {
        ClientIpResolver resolver = new ClientIpResolver(1);
        assertThat(resolver.rateLimitKey(exchange("10.0.0.5", "2001:db8:aa:bb::7")))
                .isEqualTo(resolver.rateLimitKey(exchange("10.0.0.5", "2001:db8:aa:bb::99")));
    }

    @Test
    void keepsSpringCloudGatewaySemanticsForShortOrRepeatedHeaders() {
        // Ít phần tử hơn số proxy tin cậy -> phần tử ngoài cùng bên trái (giống XForwardedRemoteAddressResolver)
        assertThat(new ClientIpResolver(3).resolve(exchange("10.0.0.5", "1.2.3.4, 5.6.7.8"))).isEqualTo("1.2.3.4");
        // Nhiều header X-Forwarded-For được nối theo thứ tự
        MockServerWebExchange twoHeaders = MockServerWebExchange.from(MockServerHttpRequest.get("/")
                .remoteAddress(new InetSocketAddress("10.0.0.5", 40000))
                .header("X-Forwarded-For", "6.6.6.6")
                .header("X-Forwarded-For", "1.2.3.4").build());
        assertThat(new ClientIpResolver(1).resolve(twoHeaders)).isEqualTo("1.2.3.4");
    }

    @Test
    void hostnameInForwardedForIsNeverResolved() {
        // Tên miền toàn ký tự hex: nếu bị coi là IP literal sẽ kích hoạt tra DNS tới tên do client kiểm soát
        assertThat(new ClientIpResolver(1).rateLimitKey(exchange("10.0.0.5", "cafe.be"))).isEqualTo("cafe.be");
    }

    private static MockServerWebExchange exchange(String remoteIp, String forwardedFor) {
        MockServerHttpRequest.BaseBuilder<?> request = MockServerHttpRequest.get("/")
                .remoteAddress(new InetSocketAddress(remoteIp, 40000));
        if (forwardedFor != null) {
            request.header("X-Forwarded-For", forwardedFor);
        }
        return MockServerWebExchange.from(request.build());
    }
}
