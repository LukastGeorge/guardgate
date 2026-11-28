package com.guardgate.auth.audit;

import java.util.Locale;

/** Tập giá trị CỐ ĐỊNH cho label {@code reason} (D24: không bao giờ lấy giá trị label từ input của người dùng). */
public enum LoginFailureReason {
    BAD_CREDENTIALS, UNKNOWN_ACCOUNT, LOCKED, DISABLED;

    public String tag() {
        return name().toLowerCase(Locale.ROOT);
    }
}
