package com.auth.backend.controller;


import com.auth.backend.dto.AuthDTOs.*;
import com.auth.backend.entity.*;
import com.auth.backend.service.AuthService;
import jakarta.servlet.http.*;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;
import java.util.Arrays;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    @Value("${app.cookie.secure}") private boolean cookieSecure;
    private final AuthService authService;

    @PostMapping("/signup")
    public ResponseEntity<ApiResponse> signup(@Valid @RequestBody SignupRequest req,
                                              HttpServletResponse res) {
        AuthResponse auth = authService.signup(req);
        User user = authService.getUserByEmail(req.getEmail());
        RefreshToken rt = authService.createRefreshToken(user);
        setRefreshCookie(res, rt.getToken());
        return ResponseEntity.ok(ApiResponse.success("Account created", auth));
    }

    @PostMapping("/login")
    public ResponseEntity<ApiResponse> login(@Valid @RequestBody LoginRequest req,
                                             HttpServletResponse res) {
        AuthResponse auth = authService.login(req);
        User user = authService.getUserByEmail(req.getEmail());
        RefreshToken rt = authService.createRefreshToken(user);
        setRefreshCookie(res, rt.getToken());
        return ResponseEntity.ok(ApiResponse.success("Login successful", auth));
    }

    @PostMapping("/refresh")
    public ResponseEntity<ApiResponse> refresh(HttpServletRequest req, HttpServletResponse res) {
        String token = extractCookie(req, "refreshToken");
        if (token == null)
            return ResponseEntity.status(401).body(ApiResponse.error("No refresh token"));

        AuthResponse auth = authService.refreshAccessToken(token);
        User user = authService.getUserByEmail(auth.getUser().getEmail());
        RefreshToken rt = authService.createRefreshToken(user);
        setRefreshCookie(res, rt.getToken());
        return ResponseEntity.ok(ApiResponse.success("Token refreshed", auth));
    }

    @PostMapping("/logout")
    public ResponseEntity<ApiResponse> logout(@AuthenticationPrincipal UserDetails userDetails,
                                              HttpServletResponse res) {
        if (userDetails != null) authService.logout(userDetails.getUsername());
        clearRefreshCookie(res);
        return ResponseEntity.ok(ApiResponse.success("Logged out"));
    }

    @GetMapping("/me")
    public ResponseEntity<ApiResponse> me(@AuthenticationPrincipal UserDetails userDetails) {
        User user = authService.getUserByEmail(userDetails.getUsername());
        return ResponseEntity.ok(ApiResponse.success("OK", UserResponse.fromUser(user)));
    }

    private void setRefreshCookie(HttpServletResponse res, String token) {
        res.addHeader("Set-Cookie", String.format(
                "refreshToken=%s; HttpOnly; %s Path=/api/auth; SameSite=Lax; Max-Age=%d",
                token, cookieSecure ? "Secure; " : "", 7 * 24 * 60 * 60));
    }

    private void clearRefreshCookie(HttpServletResponse res) {
        res.addHeader("Set-Cookie", String.format(
                "refreshToken=; HttpOnly; %s Path=/api/auth; SameSite=Lax; Max-Age=0",
                cookieSecure ? "Secure; " : ""));
    }

    private String extractCookie(HttpServletRequest req, String name) {
        if (req.getCookies() == null) return null;
        return Arrays.stream(req.getCookies())
                .filter(c -> name.equals(c.getName())).map(Cookie::getValue)
                .findFirst().orElse(null);
    }
}