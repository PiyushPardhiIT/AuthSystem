package com.auth.backend.security.oauth2;

import com.auth.backend.entity.RefreshToken;
import com.auth.backend.entity.User;
import com.auth.backend.repository.UserRepository;
import com.auth.backend.service.JwtService;
import com.auth.backend.service.RefreshTokenService;
import jakarta.servlet.http.*;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriComponentsBuilder;
import java.io.IOException;
import java.util.List;

@Component
@RequiredArgsConstructor
public class OAuth2AuthenticationSuccessHandler extends SimpleUrlAuthenticationSuccessHandler {

    @Value("${app.frontend.url}") private String frontendUrl;
    @Value("${app.cookie.secure}") private boolean cookieSecure;

    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final UserRepository userRepository;

    @Override
    public void onAuthenticationSuccess(HttpServletRequest req, HttpServletResponse res,
                                        Authentication auth) throws IOException {
        OAuth2User oAuth2User = (OAuth2User) auth.getPrincipal();
        String email = (String) oAuth2User.getAttributes().get("userEmail");
        User user = userRepository.findByEmail(email).orElseThrow();

        var userDetails = org.springframework.security.core.userdetails.User
                .withUsername(user.getEmail()).password("")
                .authorities(List.of(new SimpleGrantedAuthority("ROLE_" + user.getRole().name())))
                .build();

        String accessToken = jwtService.generateAccessToken(userDetails);
        RefreshToken refreshToken = refreshTokenService.createRefreshToken(user);

        // Set refresh token as httpOnly cookie
        res.addHeader("Set-Cookie", String.format(
                "refreshToken=%s; HttpOnly; %s Path=/api/auth; SameSite=Lax; Max-Age=%d",
                refreshToken.getToken(), cookieSecure ? "Secure; " : "", 7 * 24 * 60 * 60));

        String targetUrl = UriComponentsBuilder.fromUriString(frontendUrl + "/oauth2/callback")
                .queryParam("token", accessToken).build().toUriString();

        getRedirectStrategy().sendRedirect(req, res, targetUrl);
    }
}