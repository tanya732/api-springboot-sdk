package com.auth0.api_sdk.web;

import com.auth0.api_sdk.dpop.DpopValidator;
import com.auth0.api_sdk.token.AccessTokenValidator;
import com.auth0.jwt.interfaces.DecodedJWT;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URI;


public class SecurityFilter extends OncePerRequestFilter {
    private final boolean dpopEnabled;
    private final AccessTokenValidator accessTokenValidator;
    private final DpopValidator dpopValidator;

    public SecurityFilter(boolean dpopEnabled, AccessTokenValidator atv, DpopValidator dpop) {
        this.dpopEnabled = dpopEnabled;
        this.accessTokenValidator = atv;
        this.dpopValidator = dpop;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        try {
            DecodedJWT jwt = accessTokenValidator.validate(req.getHeader("Authorization"));

            if (dpopEnabled) {
                String dpop = req.getHeader("DPoP");
                // Extract cnf.jkt if present (DPoP access token)
                String jkt = null;
                if (jwt.getClaim("cnf") != null && !jwt.getClaim("cnf").isNull()) {
                    jkt = jwt.getClaim("cnf").asMap() != null ? (String) jwt.getClaim("cnf").asMap().get("jkt") : null;
                }
                dpopValidator.validate(
                        dpop,
                        req.getMethod(),
                        URI.create(req.getRequestURL().toString()),
                        jkt,
                        jwt.getToken()
                );
            }

            // Attach JWT to request for downstream use
            req.setAttribute("auth0.jwt", jwt);
            System.out.println("Authenticated request for subject: " + jwt.getSubject());
            chain.doFilter(req, res);
        } catch (Exception e) {
            res.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            res.setContentType("application/json");
            res.getWriter().write("{\"error\":\"unauthorized\",\"message\":\"" + e.getMessage() + "\"}");
        }
    }
}
