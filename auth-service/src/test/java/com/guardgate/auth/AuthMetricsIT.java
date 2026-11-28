package com.guardgate.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.guardgate.auth.audit.AuthMetrics;
import com.guardgate.auth.auth.dto.TokenResponse;
import com.guardgate.auth.support.AbstractIntegrationTest;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.prometheusmetrics.PrometheusMeterRegistry;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.actuate.observability.AutoConfigureObservability;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

/** Metric nghiệp vụ tăng đúng theo luồng HTTP thật (Postgres + Redis thật), và không chứa dữ liệu cá nhân. */
@AutoConfigureObservability(tracing = false)
class AuthMetricsIT extends AbstractIntegrationTest {

    private static final String PASSWORD = "Correct-Horse-Battery-1";
    private static final String SPOOFED_IP = "203.0.113.77";

    @Autowired
    private MockMvc mvc;
    @Autowired
    private ObjectMapper json;
    @Autowired
    private MeterRegistry registry;
    @Autowired
    private PrometheusMeterRegistry prometheus;
    @Autowired
    private JdbcTemplate jdbc;

    @Test
    void badCredentialsAndUnknownAccount() throws Exception {
        String email = registerNewUser();
        double bad = failures("bad_credentials");
        double unknown = failures("unknown_account");

        login(email, "Wrong-Password-1").andExpect(status().isUnauthorized());
        login(uniqueEmail(), PASSWORD).andExpect(status().isUnauthorized());

        assertThat(failures("bad_credentials")).isEqualTo(bad + 1);
        assertThat(failures("unknown_account")).isEqualTo(unknown + 1);
    }

    @Test
    void lockoutCountsOneLockThenLockedFailures() throws Exception {
        String email = registerNewUser();
        double locks = counter(AuthMetrics.ACCOUNTS_LOCKED);
        double locked = failures("locked");

        for (int i = 0; i < 5; i++) {
            login(email, "Wrong-Password-" + i).andExpect(status().isUnauthorized());
        }
        login(email, PASSWORD).andExpect(status().isUnauthorized());

        assertThat(counter(AuthMetrics.ACCOUNTS_LOCKED)).isEqualTo(locks + 1);
        assertThat(failures("locked")).isEqualTo(locked + 1);
    }

    @Test
    void disabledAccount() throws Exception {
        String email = registerNewUser();
        jdbc.update("UPDATE users SET enabled = FALSE WHERE email = ?", email);
        double disabled = failures("disabled");

        login(email, PASSWORD).andExpect(status().isUnauthorized());

        assertThat(failures("disabled")).isEqualTo(disabled + 1);
    }

    @Test
    void refreshTokenReuse() throws Exception {
        String email = registerNewUser();
        TokenResponse first = tokens(login(email, PASSWORD).andExpect(status().isOk()));
        double reuse = counter(AuthMetrics.REFRESH_REUSE);

        postJson("/api/auth/refresh", Map.of("refreshToken", first.refreshToken())).andExpect(status().isOk());
        postJson("/api/auth/refresh", Map.of("refreshToken", first.refreshToken())).andExpect(status().isUnauthorized());

        assertThat(counter(AuthMetrics.REFRESH_REUSE)).isEqualTo(reuse + 1);
    }

    /** D24: metrics không có kiểm soát truy cập như audit log -> không bao giờ chứa email, IP, user id, token. */
    @Test
    void noPersonalDataInLabels() throws Exception {
        String email = registerNewUser();
        mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .header("X-Forwarded-For", SPOOFED_IP)
                        .content(json.writeValueAsString(Map.of("email", email, "password", "Wrong-Password-1"))))
                .andExpect(status().isUnauthorized());

        String scrape = prometheus.scrape();
        assertThat(scrape).doesNotContain(email).doesNotContain(SPOOFED_IP);

        Matcher labels = Pattern.compile("[{,]([a-zA-Z_][a-zA-Z0-9_]*)=\"").matcher(scrape);
        while (labels.find()) {
            assertThat(labels.group(1)).as("label key").doesNotContainPattern("(?i)email|user|^ip$|token|^sub$");
        }
    }

    private double failures(String reason) {
        return registry.get(AuthMetrics.LOGIN_FAILURES).tag("reason", reason).counter().count();
    }

    private double counter(String name) {
        return registry.get(name).counter().count();
    }

    private String registerNewUser() throws Exception {
        String email = uniqueEmail();
        postJson("/api/auth/register", Map.of("email", email, "password", PASSWORD)).andExpect(status().isCreated());
        return email;
    }

    private ResultActions login(String email, String password) throws Exception {
        return postJson("/api/auth/login", Map.of("email", email, "password", password));
    }

    private TokenResponse tokens(ResultActions result) throws Exception {
        return json.readValue(result.andReturn().getResponse().getContentAsString(), TokenResponse.class);
    }

    private ResultActions postJson(String url, Object body) throws Exception {
        return mvc.perform(post(url).contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(body)));
    }

    private static String uniqueEmail() {
        return "metrics-" + UUID.randomUUID() + "@example.com";
    }
}
