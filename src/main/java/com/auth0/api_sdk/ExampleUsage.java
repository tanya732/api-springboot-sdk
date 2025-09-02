package com.auth0.api_sdk;

import com.auth0.api_sdk.jwks.JwksProviderRegistry;
import com.auth0.api_sdk.token.AccessTokenValidator;
import com.auth0.jwt.exceptions.JWTVerificationException;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

public class ExampleUsage {

    public static void main(String[] args) {
        // Replace with your actual token
        String yourBearerToken = "Bearer " + "";

        // 1. Define the allowed issuer(s)
        List<String> allowedIssuers = Arrays.asList("");

        // 2. Create the JWKS Provider Registry with your issuers
        JwksProviderRegistry registry = new JwksProviderRegistry(allowedIssuers);

        // 3. Define the expected audience and any required claims
        String expectedAudience = "https://api-sdk";
        long clockSkewSeconds = 60; // For small clock differences

        // Example for a custom required claim
        // Map<String, String> requiredClaims = Collections.singletonMap("claimName", "expectedValue");
        Map<String, String> requiredClaims = Collections.emptyMap();

        // 4. Instantiate the AccessTokenValidator with the registry
        AccessTokenValidator validator = new AccessTokenValidator(
                expectedAudience,
                clockSkewSeconds,
                registry,
                requiredClaims
        );

        // 5. Validate the token
        try {
            validator.validate(yourBearerToken);
            System.out.println("Token is valid!");
        } catch (JWTVerificationException e) {
            System.err.println("Token validation failed: " + e.getMessage());
        }
    }
}
