package com.auth.backend.security.oauth2;

import jakarta.servlet.http.*;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.stereotype.Component;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

@Component
@Slf4j
public class OAuth2AuthenticationFailureHandler extends SimpleUrlAuthenticationFailureHandler {

    @Value("${app.frontend.url}") private String frontendUrl;

    @Override
    public void onAuthenticationFailure(HttpServletRequest req, HttpServletResponse res,
                                        AuthenticationException ex) throws IOException {
        log.error("OAuth2 failure: {}", ex.getMessage());
        String error = URLEncoder.encode(
                ex.getMessage() != null ? ex.getMessage() : "Authentication failed",
                StandardCharsets.UTF_8);
        getRedirectStrategy().sendRedirect(req, res, frontendUrl + "/login?error=" + error);
    }
}