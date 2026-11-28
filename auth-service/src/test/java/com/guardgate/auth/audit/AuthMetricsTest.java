package com.guardgate.auth.audit;

import static org.assertj.core.api.Assertions.assertThat;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;

class AuthMetricsTest {

    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final AuthMetrics metrics = new AuthMetrics(registry);

    /** D24: counter có sẵn ở 0 -> increase()/rate() của Prometheus thấy cả sự kiện ĐẦU TIÊN. */
    @Test
    void allCountersExistAtZero() {
        for (String reason : new String[] {"bad_credentials", "unknown_account", "locked", "disabled"}) {
            assertThat(failures(reason).count()).as(reason).isZero();
        }
        assertThat(registry.get(AuthMetrics.ACCOUNTS_LOCKED).counter().count()).isZero();
        assertThat(registry.get(AuthMetrics.REFRESH_REUSE).counter().count()).isZero();
        assertThat(registry.get(AuthMetrics.LOGIN_FAILURES).counters()).hasSize(4);
    }

    @Test
    void loginFailureIncrementsOnlyItsReason() {
        metrics.loginFailure(LoginFailureReason.LOCKED);
        metrics.loginFailure(LoginFailureReason.LOCKED);

        assertThat(failures("locked").count()).isEqualTo(2.0);
        assertThat(failures("bad_credentials").count()).isZero();
        assertThat(failures("unknown_account").count()).isZero();
        assertThat(failures("disabled").count()).isZero();
    }

    @Test
    void lockAndReuseCounters() {
        metrics.accountLocked();
        metrics.refreshReuse();
        metrics.refreshReuse();

        assertThat(registry.get(AuthMetrics.ACCOUNTS_LOCKED).counter().count()).isEqualTo(1.0);
        assertThat(registry.get(AuthMetrics.REFRESH_REUSE).counter().count()).isEqualTo(2.0);
    }

    @Test
    void reasonTagsAreSnakeCase() {
        assertThat(LoginFailureReason.BAD_CREDENTIALS.tag()).isEqualTo("bad_credentials");
        assertThat(LoginFailureReason.UNKNOWN_ACCOUNT.tag()).isEqualTo("unknown_account");
    }

    private Counter failures(String reason) {
        return registry.get(AuthMetrics.LOGIN_FAILURES).tag("reason", reason).counter();
    }
}
