package com.guardgate.auth.user;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.guardgate.auth.config.BootstrapAdminProperties;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

class AdminBootstrapTest {

    private final UserRepository users = mock(UserRepository.class);
    private final PasswordEncoder encoder = mock(PasswordEncoder.class);

    /**
     * BCrypt chỉ dùng 72 byte đầu: mật khẩu dài hơn sẽ "đúng" với mọi chuỗi có chung 72 byte đầu.
     * 30 ký tự tiếng Việt có dấu (≈ 3 byte mỗi ký tự) vẫn ≤ 64 ký tự nhưng vượt 72 byte.
     */
    @Test
    void rejectsPasswordOver72Utf8Bytes() {
        String password = "ẩ".repeat(30);
        AdminBootstrap bootstrap = new AdminBootstrap(
                new BootstrapAdminProperties("admin@example.com", password), users, encoder);
        when(users.existsByEmail(anyString())).thenReturn(false);

        assertThatThrownBy(() -> bootstrap.run(null))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("72")
                .hasMessageNotContaining(password);
        verify(users, never()).save(any());
    }
}
