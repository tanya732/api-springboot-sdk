package com.auth0.api_sdk.jwks;

import com.auth0.jwk.GuavaCachedJwkProvider;
import com.auth0.jwk.JwkProvider;
import com.auth0.jwk.JwkProviderBuilder;
import com.auth0.jwk.UrlJwkProvider;

import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

public class JwksProviderRegistry {
    private final Map<String, JwkProvider> byIssuer;

    /**
     * Constructs a JwksProviderRegistry with a list of allowed issuers.
     * Each issuer gets its own cached and rate-limited JwkProvider.
     *
     * @param issuers The list of allowed issuer URLs.
     */
    public JwksProviderRegistry(List<String> issuers) {
        this.byIssuer = issuers.stream().collect(
                Collectors.toMap(
                        i -> i,
                        i -> {
                            // The JwkProviderBuilder automatically adds ".well-known/jwks.json" to the URL.
                            // We only need to provide the base issuer URL.
                            return new JwkProviderBuilder(i)
                                    .cached(10, 24, TimeUnit.HOURS)
                                    .rateLimited(10, 1, TimeUnit.MINUTES)
                                    .build();
                        }
                ));
    }


    /**
     * Retrieves the JwkProvider for a given issuer.
     *
     * @param issuer The issuer URL.
     * @return The JwkProvider for that issuer.
     * @throws IllegalArgumentException if the issuer is not known to the registry.
     */
    public JwkProvider forIssuer(String issuer) {
        JwkProvider p = byIssuer.get(issuer);
        if (p == null) {
            throw new IllegalArgumentException("Unknown issuer: " + issuer);
        }
        return p;
    }

    /**
     * Checks if a given issuer is allowed by this registry.
     *
     * @param issuer The issuer URL.
     * @return true if the issuer is in the registry, false otherwise.
     */
    public boolean isAllowed(String issuer) {
        return byIssuer.containsKey(issuer);
    }
}
