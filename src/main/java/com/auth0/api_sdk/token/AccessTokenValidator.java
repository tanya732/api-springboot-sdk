package com.auth0.api_sdk.token;

import com.auth0.api_sdk.jwks.JwksProviderRegistry;
import com.auth0.jwk.Jwk;
import com.auth0.jwk.JwkException;
import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.exceptions.SignatureVerificationException;
import com.auth0.jwt.interfaces.Claim;
import com.auth0.jwt.interfaces.DecodedJWT;
import org.springframework.beans.factory.annotation.Value;

import java.security.interfaces.RSAPublicKey;
import java.util.*;

public class AccessTokenValidator {
    private final String audience;
    private final List<String> allowedIssuers = Arrays.asList("https://dev-1d0n1sw366kblim2.us.auth0.com/");
    private final long clockSkewSeconds;
    private final JwksProviderRegistry registry;
    private final Map<String, String> requiredClaims;

    public AccessTokenValidator(String audience,
                                long clockSkewSeconds, JwksProviderRegistry registry,
                                Map<String, String> requiredClaims) {
        this.audience = audience;
        this.clockSkewSeconds = clockSkewSeconds;
        this.registry = registry;
        this.requiredClaims = requiredClaims != null ? requiredClaims : Collections.emptyMap();
    }

    public DecodedJWT validate(String bearer) throws JWTVerificationException {
        if (bearer == null || !bearer.startsWith("Bearer ")) {
            throw new JWTVerificationException("Missing Bearer token");
        }
        String token = bearer.substring("Bearer ".length());
        DecodedJWT decoded = JWT.decode(token);

        String iss = decoded.getIssuer();

        if (!registry.isAllowed(iss)) {
            throw new JWTVerificationException("Issuer not allowed: " + iss);
        }

        String kid = decoded.getKeyId();
        try {
            Jwk jwk = registry.forIssuer(iss).get(kid);
            Algorithm alg = Algorithm.RSA256((RSAPublicKey) jwk.getPublicKey(), null);

            JWTVerifier.BaseVerification base = (JWTVerifier.BaseVerification)
                    JWT.require(alg).withIssuer(iss).acceptLeeway(clockSkewSeconds);

            if (audience != null && !audience.trim().isEmpty()) {
                base.withAudience(audience);
            }

            JWTVerifier verifier = base.build();
            DecodedJWT verified = verifier.verify(token);

            // Custom claims validation (simple equals or regex if value starts with ~/)
            for (Map.Entry<String,String> e : requiredClaims.entrySet()) {
                String name = e.getKey();
                String expected = e.getValue();
                Claim c = verified.getClaim(name);
                if (c.isNull()) throw new JWTVerificationException("Missing claim: " + name);
                String actual = c.asString();
                if (expected.startsWith("~/") && expected.endsWith("/")) {
                    String regex = expected.substring(2, expected.length()-1);
                    if (actual == null || !actual.matches(regex)) {
                        throw new JWTVerificationException("Claim " + name + " failed regex");
                    }
                } else if (!Objects.equals(actual, expected)) {
                    throw new JWTVerificationException("Claim " + name + " mismatch");
                }
            }
            return verified;

        } catch (JwkException e) {
            throw new SignatureVerificationException(Algorithm.none(), e);
        }
    }
}
