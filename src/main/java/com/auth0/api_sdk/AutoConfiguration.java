package com.auth0.api_sdk;

import com.auth0.api_sdk.dpop.DpopValidator;
import com.auth0.api_sdk.jwks.JwksProviderRegistry;
import com.auth0.api_sdk.token.AccessTokenValidator;
import com.auth0.api_sdk.web.SecurityFilter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.Arrays;
import java.util.List;

@EnableConfigurationProperties(Auth0ApiSecurityProperties.class)
@Configuration
public class AutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public JwksProviderRegistry jwksProviderRegistry(Auth0ApiSecurityProperties props) {
        return new JwksProviderRegistry(props.getAllowedIssuers());
    }

    @Bean
    @ConditionalOnMissingBean
    public AccessTokenValidator accessTokenValidator(
            Auth0ApiSecurityProperties props, JwksProviderRegistry jwks) {
        return new AccessTokenValidator(props.getAudience(),
                props.getClockSkewSeconds(), jwks, props.getRequiredClaims());
    }

    @Bean
    @ConditionalOnMissingBean
    public DpopValidator dpopValidator(Auth0ApiSecurityProperties props) {
        return new DpopValidator(props.getClockSkewSeconds());
    }

    @Bean
    public SecurityFilter auth0SecurityFilter(Auth0ApiSecurityProperties props,
                                              AccessTokenValidator atv, DpopValidator dpop) {
        return new SecurityFilter(props.isDpopEnabled(), atv, dpop);
    }
}
