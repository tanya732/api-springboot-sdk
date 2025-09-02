package com.auth0.api_sdk;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;


@ConfigurationProperties(prefix = "auth0.api")
public class Auth0ApiSecurityProperties {
    /**
     * Audience expected in the access token (API identifier).
     */
    private String audience;

    /**
     * Allowed issuers (supports Auth0 custom domains & multiple custom domains).
     * Example: ["https://login.yourco.com/", "https://api.yourco.com/"]
     */
    private List<String> allowedIssuers = new ArrayList<>();

    /**
     * Enable DPoP verification.
     */
    private boolean dpopEnabled = true;

    /**
     * Skew window for iat checks (seconds)
     */
    private long clockSkewSeconds = 60;

    /**
     * Optional: custom claim validators (by claim name) with expected values/patterns.
     * You can wire programmatically via a @Bean of Map<String,String> if desired.
     */
    private Map<String, String> requiredClaims = new HashMap<>();

    // getters/setters omitted for brevity

    public String getAudience() {
        return audience;
    }

    public void setAudience(String audience) {
        this.audience = audience;
    }

    public List<String> getAllowedIssuers() {
        return allowedIssuers;
    }

    public void setAllowedIssuers(List<String> allowedIssuers) {
        this.allowedIssuers = allowedIssuers;
    }

    public boolean isDpopEnabled() {
        return dpopEnabled;
    }

    public void setDpopEnabled(boolean dpopEnabled) {
        this.dpopEnabled = dpopEnabled;
    }

    public long getClockSkewSeconds() {
        return clockSkewSeconds;
    }

    public void setClockSkewSeconds(long clockSkewSeconds) {
        this.clockSkewSeconds = clockSkewSeconds;
    }

    public Map<String, String> getRequiredClaims() {
        return requiredClaims;
    }

    public void setRequiredClaims(Map<String, String> requiredClaims) {
        this.requiredClaims = requiredClaims;
    }

}
