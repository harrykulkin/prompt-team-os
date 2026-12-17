package com.starter.notify;

import java.util.Set;

/**
 * Dependency-free unit checks for PackageFilter (runs directly via `javac` + `java`).
 */
public final class PackageFilterTest {
    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    public static void main(String[] args) {
        Set<String> allow = PackageFilter.parseAllowlist("com.example.threads, com.example.social");
        check(PackageFilter.isAllowedPackage("com.example.threads", allow), "exact match failed");
        check(PackageFilter.isAllowedPackage("com.example.social", allow), "second package failed");
        check(!PackageFilter.isAllowedPackage("com.example.threads.fake", allow), "suffix look-alike passed");
        check(!PackageFilter.isAllowedPackage(null, allow), "null passed");

        check(PackageFilter.isSensitiveCodeNotice("Your OTP is 123456"), "OTP not filtered");
        check(PackageFilter.isSensitiveCodeNotice("보안 코드 998877"), "Korean code not filtered");
        check(!PackageFilter.isSensitiveCodeNotice("Reply on your weekend post"), "normal text filtered");

        PackageFilter.DedupWindow win = new PackageFilter.DedupWindow();
        long t0 = 1_700_000_000_000L;
        check(!win.seenRecently("k1", t0), "first insert flagged duplicate");
        check(win.seenRecently("k1", t0 + 60_000L), "repeat within 10m not deduped");
        check(!win.seenRecently("k1", t0 + PackageFilter.REPEAT_WINDOW_MS + 1L), "expired key still deduped");
        System.out.println("PackageFilterTest PASSED");
    }
}
