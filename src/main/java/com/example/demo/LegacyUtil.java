package com.example.demo;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * DELIBERATELY INSECURE demo code so that the Snyk Code (SAST) scan has findings to report to CloudBees Unify.
 * Not used by the application. Do not copy these patterns into real code.
 * The constant below is a fictional placeholder, not a real secret.
 */
public final class LegacyUtil {

    // Fictional placeholder value (expected Snyk Code finding: hardcoded security-relevant constant)
    private static final String LEGACY_SIGNING_KEY = "demo-not-a-real-key-0000";

    private LegacyUtil() {
    }

    // Expected Snyk Code finding: password hash with insufficient computational effort (unsalted MD5)
    public static String hashPassword(String password) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest((password + LEGACY_SIGNING_KEY).getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest);
    }
}
