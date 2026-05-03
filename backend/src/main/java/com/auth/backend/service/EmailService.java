package com.auth.backend.service;


import com.auth.backend.entity.*;
import com.auth.backend.exception.ResourceNotFoundException;
import com.auth.backend.repository.*;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import jakarta.mail.internet.MimeMessage;
import java.time.LocalDateTime;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Slf4j
public class EmailService {

    @Value("${app.frontend.url}")
    private String frontendUrl;

    private final JavaMailSender mailSender;
    private final UserRepository userRepository;
    private final EmailVerificationTokenRepository verificationTokenRepository;
    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private final PasswordEncoder passwordEncoder;

    @Transactional
    public void sendVerificationEmail(User user) {
        verificationTokenRepository.deleteByUser(user);

        String token = UUID.randomUUID().toString();
        verificationTokenRepository.save(
                EmailVerificationToken.builder()
                        .token(token)
                        .user(user)
                        .expiryDate(LocalDateTime.now().plusHours(24))
                        .build()
        );

        sendEmail(user.getEmail(), "Verify your email",
                "<p>Hello " + user.getName() + ",</p>" +
                        "<p>Click to verify: <a href='" + frontendUrl + "/verify-email?token=" + token + "'>Verify Email</a></p>" +
                        "<p>Expires in 24 hours.</p>"
        );
    }

    @Transactional
    public void verifyEmail(String token) {
        EmailVerificationToken vToken = verificationTokenRepository.findByToken(token)
                .orElseThrow(() -> new RuntimeException("Invalid verification token"));

        if (vToken.isExpired()) {
            verificationTokenRepository.delete(vToken);
            throw new RuntimeException("Token expired. Please request a new one.");
        }

        User user = vToken.getUser();
        user.setEmailVerified(true);
        userRepository.save(user);
        verificationTokenRepository.delete(vToken);
    }

    @Transactional
    public void sendPasswordResetEmail(String email) {
        userRepository.findByEmail(email).ifPresent(user -> {
            if (user.getProvider() != User.AuthProvider.LOCAL) return;

            passwordResetTokenRepository.deleteByUserId(user.getId());

            String token = UUID.randomUUID().toString();
            passwordResetTokenRepository.save(
                    PasswordResetToken.builder()
                            .token(token)
                            .user(user)
                            .expiryDate(LocalDateTime.now().plusHours(1))
                            .used(false)
                            .build()
            );

            sendEmail(user.getEmail(), "Reset your password",
                    "<p>Hello " + user.getName() + ",</p>" +
                            "<p>Click to reset: <a href='" + frontendUrl + "/reset-password?token=" + token + "'>Reset Password</a></p>" +
                            "<p>Expires in 1 hour.</p>"
            );
        });
    }

    @Transactional
    public void resetPassword(String token, String newPassword) {
        PasswordResetToken resetToken = passwordResetTokenRepository.findByToken(token)
                .orElseThrow(() -> new RuntimeException("Invalid reset token"));

        if (resetToken.getUsed()) throw new RuntimeException("Link already used");
        if (resetToken.isExpired()) throw new RuntimeException("Token expired");

        User user = resetToken.getUser();
        user.setPassword(passwordEncoder.encode(newPassword));
        userRepository.save(user);

        resetToken.setUsed(true);
        passwordResetTokenRepository.save(resetToken);
    }

    private void sendEmail(String to, String subject, String htmlBody) {
        try {
            MimeMessage message = mailSender.createMimeMessage();
            MimeMessageHelper helper = new MimeMessageHelper(message, true, "UTF-8");
            helper.setTo(to);
            helper.setSubject(subject);
            helper.setText(htmlBody, true);
            mailSender.send(message);
        } catch (Exception e) {
            log.error("Failed to send email to {}: {}", to, e.getMessage());
            throw new RuntimeException("Email sending failed");
        }
    }
}