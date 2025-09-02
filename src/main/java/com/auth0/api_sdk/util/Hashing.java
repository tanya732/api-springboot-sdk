package com.auth0.api_sdk.util;

import java.security.MessageDigest;
import java.util.Base64;

public final class Hashing {
    private Hashing(){}
    public static byte[] sha256(byte[] input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return md.digest(input);
    }
    public static String b64Url(byte[] input) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(input);
    }
}
