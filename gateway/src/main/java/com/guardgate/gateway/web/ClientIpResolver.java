package com.guardgate.gateway.web;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;

/**
 * Xác định IP thật của client (D9). Dùng cho X-Forwarded-For gửi xuống service và cho rate limit.
 *
 * <ul>
 *   <li>{@code trustedProxies = 0} (chạy local, gateway là điểm vào): dùng địa chỉ TCP, bỏ qua mọi
 *       X-Forwarded-For do client gửi vì client có thể ghi bất kỳ giá trị nào.</li>
 *   <li>{@code trustedProxies = n} (sau ingress/load balancer): mỗi proxy NỐI IP nó thấy vào cuối header,
 *       nên chỉ tin phần tử thứ n tính từ bên phải; các giá trị bên trái có thể do client tự đặt.</li>
 * </ul>
 */
@Component
public class ClientIpResolver {

    /**
     * IPv4 dạng số chấm, hoặc chuỗi có dấu ':' (IPv6). Tên miền không bao giờ chứa ':', nên một giá trị như
     * {@code cafe.be} trong X-Forwarded-For (toàn ký tự hex) KHÔNG khớp và không bao giờ kích hoạt tra DNS.
     */
    private static final Pattern IP_LITERAL =
            Pattern.compile("(\\d{1,3}\\.){3}\\d{1,3}|[0-9a-fA-F.]*:[0-9a-fA-F:.]*");

    private final int trustedProxies;

    public ClientIpResolver(@Value("${guardgate.gateway.trusted-proxies:0}") int trustedProxies) {
        if (trustedProxies < 0) {
            throw new IllegalArgumentException("trusted-proxies must be >= 0");
        }
        this.trustedProxies = trustedProxies;
    }

    public String resolve(ServerWebExchange exchange) {
        String host = clientHost(exchange);
        if (host == null) {
            return "unknown";
        }
        InetAddress address = parseLiteral(host);
        return address != null ? address.getHostAddress() : host;
    }

    /**
     * Khoá bucket rate limit theo IP (GĐ8). IPv4: địa chỉ đầy đủ. IPv6: prefix /64, vì một client IPv6 thường được
     * cấp cả /64 và có thể đổi 64 bit cuối tuỳ ý để lấy bucket mới. Địa chỉ IPv4-mapped ({@code ::ffff:a.b.c.d})
     * được Java chuyển sẵn thành {@link Inet4Address} nên vẫn tính là IPv4.
     */
    public String rateLimitKey(ServerWebExchange exchange) {
        String host = clientHost(exchange);
        InetAddress address = host == null ? null : parseLiteral(host);
        if (address == null) {
            return host == null ? "unknown" : host;
        }
        if (address instanceof Inet6Address) {
            byte[] bytes = address.getAddress();
            Arrays.fill(bytes, 8, 16, (byte) 0);
            try {
                return InetAddress.getByAddress(bytes).getHostAddress() + "/64";
            } catch (UnknownHostException e) {
                throw new IllegalStateException("16-byte address is always valid", e);
            }
        }
        return address.getHostAddress();
    }

    /**
     * Chuỗi địa chỉ của client, KHÔNG tra DNS. Tự đọc X-Forwarded-For thay vì dùng
     * {@code XForwardedRemoteAddressResolver} của Spring Cloud Gateway: resolver đó tạo {@code new InetSocketAddress(host,
     * port)}, và constructor này TRA DNS cho mọi giá trị không phải IP (GĐ8: phát hiện bởi test
     * {@code hostnameInForwardedForIsNeverResolved}). Ngữ nghĩa giữ nguyên: phần tử thứ n tính từ bên phải; header ít
     * phần tử hơn n thì lấy phần tử ngoài cùng bên trái; không có header thì dùng địa chỉ TCP.
     */
    private String clientHost(ServerWebExchange exchange) {
        if (trustedProxies > 0) {
            List<String> values = exchange.getRequest().getHeaders().getOrEmpty("X-Forwarded-For").stream()
                    .flatMap(header -> Arrays.stream(header.split(",")))
                    .map(String::trim)
                    .filter(value -> !value.isEmpty())
                    .toList();
            if (!values.isEmpty()) {
                return values.get(Math.max(0, values.size() - trustedProxies));
            }
        }
        InetSocketAddress remote = exchange.getRequest().getRemoteAddress();
        if (remote == null) {
            return null;
        }
        return remote.getAddress() != null ? remote.getAddress().getHostAddress() : remote.getHostString();
    }

    /** Chỉ parse chuỗi là IP literal (không bao giờ tra DNS cho tên do client gửi trong X-Forwarded-For). */
    private static InetAddress parseLiteral(String host) {
        if (host == null || !IP_LITERAL.matcher(host).matches()) {
            return null;
        }
        try {
            return InetAddress.getByName(host);
        } catch (UnknownHostException e) {
            return null;
        }
    }

    public boolean behindTrustedProxy() {
        return trustedProxies > 0;
    }
}
