package com.auth0.api_sdk.dpop;

import com.auth0.api_sdk.util.Hashing;
import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

public class DpopValidator {
    private final long clockSkewSeconds;
    private final ObjectMapper om = new ObjectMapper();

    public DpopValidator(long clockSkewSeconds) {
        this.clockSkewSeconds = clockSkewSeconds;
    }

    public void validate(String dpopHeader, String method, URI uri, String accessTokenCnfJkt, String accessToken)
            throws Exception {
        if (dpopHeader == null || dpopHeader.trim().isEmpty()) {
            throw new IllegalArgumentException("Missing DPoP header");
        }

        DecodedJWT proof = JWT.decode(dpopHeader);
        Map<String, Object> jwk = proof.getHeaderClaim("jwk").asMap();
        if (jwk == null) throw new SecurityException("DPoP proof missing JWK header");

        // Build public key from JWK (RSA only in this minimal example)
        String kty = (String) jwk.get("kty");
        if (!"RSA".equals(kty)) throw new SecurityException("Unsupported DPoP kty: " + kty);
        RSAPublicKey pub = JwkUtil.fromRsaJwk(jwk);

        Algorithm alg = Algorithm.RSA256(pub, null);
        // Verify signature (throws if invalid)
        alg.verify(proof);

        // Validate required claims
        String htm = proof.getClaim("htm").asString();
        String htu = proof.getClaim("htu").asString();
        Long iat = proof.getClaim("iat").asLong();
        String jti = proof.getClaim("jti").asString();

        if (htm == null || htu == null || iat == null || jti == null) {
            throw new SecurityException("DPoP proof missing required claims");
        }
        if (!method.equalsIgnoreCase(htm)) throw new SecurityException("DPoP htm mismatch");
        if (!normalize(uri).equalsIgnoreCase(htu)) throw new SecurityException("DPoP htu mismatch");

        long now = Instant.now().getEpochSecond();
        if (Math.abs(now - iat) > clockSkewSeconds + 120) { // small lifetime window
            throw new SecurityException("DPoP iat outside acceptable window");
        }

        // If access token is provided, validate ath (hash of the ASCII access token using SHA-256, base64url)
        String ath = proof.getClaim("ath").asString();
        if (accessToken != null && ath != null) {
            String expectedAth = Hashing.b64Url(Hashing.sha256(accessToken.getBytes("US-ASCII")));
            if (!expectedAth.equals(ath)) throw new SecurityException("DPoP ath mismatch");
        }

        // If the AT is a DPoP access token, enforce key binding via cnf.jkt == thumbprint(jwk)
        if (accessTokenCnfJkt != null) {
            String jkt = JwkUtil.sha256ThumbprintB64Url(jwk);
            if (!accessTokenCnfJkt.equals(jkt)) throw new SecurityException("cnf.jkt mismatch");
        }
    }

    private static String normalize(URI uri) {
        // RFC: scheme/host/port/path, no query/fragment
        int port = uri.getPort();
        String hostPort = port == -1 ? uri.getHost() : (uri.getHost() + ":" + port);
        String path = (uri.getPath() == null || uri.getPath().isEmpty()) ? "/" : uri.getPath();
        return uri.getScheme() + "://" + hostPort + path;
    }

    // --- Helpers for JWK (minimal)
    static class JwkUtil {
        static RSAPublicKey fromRsaJwk(Map<String, Object> jwk) throws Exception {
            byte[] n = Base64.getUrlDecoder().decode((String) jwk.get("n"));
            byte[] e = Base64.getUrlDecoder().decode((String) jwk.get("e"));
            java.security.spec.RSAPublicKeySpec spec =
                    new java.security.spec.RSAPublicKeySpec(new java.math.BigInteger(1, n),
                            new java.math.BigInteger(1, e));
            KeyFactory kf = KeyFactory.getInstance("RSA");
            return (RSAPublicKey) kf.generatePublic(spec);
        }
        static String sha256ThumbprintB64Url(Map<String,Object> jwk) throws Exception {
            // Per RFC 9449 / RFC 7638: JWK Thumbprint over ordered members
            String canonical = "{\"e\":\"" + jwk.get("e") + "\",\"kty\":\"" + jwk.get("kty") + "\",\"n\":\"" + jwk.get("n") + "\"}";
            byte[] digest = Hashing.sha256(canonical.getBytes("UTF-8"));
            return Hashing.b64Url(digest);
        }
    }
}
