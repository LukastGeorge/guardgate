package com.guardgate.auth.audit;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import java.util.EnumMap;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * Metric bảo mật của auth-service (Prometheus):
 * <ul>
 *   <li>{@code guardgate_auth_login_failures_total{reason}}</li>
 *   <li>{@code guardgate_auth_accounts_locked_total}</li>
 *   <li>{@code guardgate_auth_refresh_reuse_total}</li>
 * </ul>
 * D24: mọi counter được đăng ký NGAY trong constructor với giá trị 0 (nếu không, series chỉ xuất hiện ở lần tăng
 * đầu tiên và {@code increase()} bỏ sót đúng sự kiện đó); label chỉ lấy từ enum, không chứa email/IP/user id.
 * Chi tiết "ai, từ đâu" nằm trong audit log, nơi có kiểm soát truy cập.
 */
@Component
public class AuthMetrics {

    public static final String LOGIN_FAILURES = "guardgate.auth.login.failures";
    public static final String ACCOUNTS_LOCKED = "guardgate.auth.accounts.locked";
    public static final String REFRESH_REUSE = "guardgate.auth.refresh.reuse";

    private final Map<LoginFailureReason, Counter> loginFailures = new EnumMap<>(LoginFailureReason.class);
    private final Counter accountsLocked;
    private final Counter refreshReuse;

    public AuthMetrics(MeterRegistry registry) {
        for (LoginFailureReason reason : LoginFailureReason.values()) {
            loginFailures.put(reason, Counter.builder(LOGIN_FAILURES)
                    .description("Failed login attempts by reason")
                    .tag("reason", reason.tag())
                    .register(registry));
        }
        accountsLocked = Counter.builder(ACCOUNTS_LOCKED)
                .description("Accounts locked after too many failed logins")
                .register(registry);
        refreshReuse = Counter.builder(REFRESH_REUSE)
                .description("Rotated refresh tokens presented again (possible token theft)")
                .register(registry);
    }

    public void loginFailure(LoginFailureReason reason) {
        loginFailures.get(reason).increment();
    }

    public void accountLocked() {
        accountsLocked.increment();
    }

    public void refreshReuse() {
        refreshReuse.increment();
    }
}
