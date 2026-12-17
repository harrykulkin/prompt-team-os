package com.starter.notify;

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure Java package allowlist, OTP/2FA suppression, and 10-minute deduplication logic
 * for phone notification mirroring.
 */
public final class PackageFilter {
    public static final long REPEAT_WINDOW_MS = 10L * 60L * 1000L;

    private static final Pattern SENSITIVE_CODE_RE = Pattern.compile(
            "\\bOTP\\b|verification\\s*code|security\\s*code|login\\s*code|passcode|"
                    + "인증\\s*(?:번호|코드)|보안\\s*코드|로그인\\s*(?:코드|승인)|2단계\\s*인증|비밀번호\\s*(?:재설정|변경)",
            Pattern.CASE_INSENSITIVE
    );

    private PackageFilter() {
    }

    /** Return exact match check against configured allowlisted package names. */
    public static boolean isAllowedPackage(String pkg, Set<String> allowlist) {
        if (pkg == null || allowlist == null || allowlist.isEmpty()) {
            return false;
        }
        return allowlist.contains(pkg.trim());
    }

    /** Parse comma-separated package names into an immutable allowlist. */
    public static Set<String> parseAllowlist(String csv) {
        if (csv == null || csv.trim().isEmpty()) {
            return Collections.emptySet();
        }
        Set<String> out = new HashSet<>();
        for (String part : csv.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                out.add(trimmed);
            }
        }
        return Collections.unmodifiableSet(out);
    }

    /** Drop authentication, OTP, and login confirmation alerts before leaving the device. */
    public static boolean isSensitiveCodeNotice(String text) {
        return text != null && SENSITIVE_CODE_RE.matcher(text).find();
    }

    /** Track seen dedup keys in-memory across REPEAT_WINDOW_MS. */
    public static final class DedupWindow {
        private final Map<String, Long> seen = new HashMap<>();

        public synchronized boolean seenRecently(String key, long nowMs) {
            Iterator<Map.Entry<String, Long>> it = seen.entrySet().iterator();
            while (it.hasNext()) {
                if (nowMs - it.next().getValue() > REPEAT_WINDOW_MS) {
                    it.remove();
                }
            }
            if (seen.containsKey(key)) {
                return true;
            }
            seen.put(key, nowMs);
            return false;
        }

        public synchronized void forget(String key) {
            seen.remove(key);
        }
    }
}
