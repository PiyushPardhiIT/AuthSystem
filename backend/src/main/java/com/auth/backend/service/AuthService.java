package com.auth.backend.service;


import com.auth.backend.dto.AuthDTOs.*;
import com.auth.backend.entity.*;
import com.auth.backend.exception.*;
import com.auth.backend.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.*;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.util.*;

/*
 * LOGIN FLOW:
 * 1. AuthenticationManager calls UserDetailsService.loadUserByUsername(email)
 * 2. It then calls passwordEncoder.matches(rawPassword, storedHash)
 * 3. On success → generate JWT access token + DB refresh token
 * 4. Access token returned in body, refresh token set as httpOnly cookie by controller
 *
 * WHY TWO TOKENS?
 * - Access token: stateless, validated by signature, short-lived (15 min)
 * - Refresh token: stateful (in DB), revocable, long-lived (7 days)
 * - If access token is stolen → 15 min exposure max
 * - If refresh token is stolen → server can revoke it
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final AuthenticationManager authenticationManager;
    private final EmailService emailService;

    @Transactional
    public AuthResponse signup(SignupRequest request) {
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new EmailAlreadyExistsException("Email already in use");
        }

        User user = userRepository.save(User.builder()
                .name(request.getName())
                .email(request.getEmail().toLowerCase().trim())
                .password(passwordEncoder.encode(request.getPassword()))
                .provider(User.AuthProvider.LOCAL)
                .role(User.Role.USER)
                .emailVerified(false)
                .enabled(true)
                .build());

        try { emailService.sendVerificationEmail(user); }
        catch (Exception e) { log.warn("Could not send verification email: {}", e.getMessage()); }

        return buildAuthResponse(user);
    }

    @Transactional
    public AuthResponse login(LoginRequest request) {
        try {
            var auth = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            request.getEmail().toLowerCase().trim(), request.getPassword()));

            User user = userRepository.findByEmail(
                    ((UserDetails) auth.getPrincipal()).getUsername()).orElseThrow();

            return buildAuthResponse(user);
        } catch (BadCredentialsException e) {
            // Generic message prevents user enumeration attacks
            throw new InvalidCredentialsException("Invalid email or password");
        }
    }

    @Transactional
    public AuthResponse refreshAccessToken(String refreshTokenValue) {
        RefreshToken token = refreshTokenService.findByToken(refreshTokenValue);
        refreshTokenService.verifyExpiration(token);

        User user = token.getUser();
        // Token rotation — old token deleted, new one issued
        refreshTokenService.deleteByUser(user);

        String accessToken = jwtService.generateAccessToken(
                org.springframework.security.core.userdetails.User
                        .withUsername(user.getEmail())
                        .password(user.getPassword() != null ? user.getPassword() : "")
                        .authorities("ROLE_" + user.getRole().name())
                        .build(),
                Map.of("role", user.getRole().name(), "userId", user.getId())
        );

        return AuthResponse.builder()
                .accessToken(accessToken).tokenType("Bearer")
                .user(UserResponse.fromUser(user)).build();
    }

    @Transactional
    public void logout(String email) {
        userRepository.findByEmail(email).ifPresent(refreshTokenService::deleteByUser);
    }

    public User getUserByEmail(String email) {
        return userRepository.findByEmail(email)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
    }

    public RefreshToken createRefreshToken(User user) {
        return refreshTokenService.createRefreshToken(user);
    }

    private AuthResponse buildAuthResponse(User user) {
        var userDetails = org.springframework.security.core.userdetails.User
                .withUsername(user.getEmail())
                .password(user.getPassword() != null ? user.getPassword() : "")
                .authorities("ROLE_" + user.getRole().name()).build();

        String accessToken = jwtService.generateAccessToken(userDetails,
                Map.of("role", user.getRole().name(), "userId", user.getId()));

        return AuthResponse.builder()
                .accessToken(accessToken).tokenType("Bearer")
                .user(UserResponse.fromUser(user)).build();
    }
}