package com.auth.backend.dto;


import com.auth.backend.entity.User;
import jakarta.validation.constraints.*;
import lombok.*;

public class AuthDTOs {

    @Data @NoArgsConstructor @AllArgsConstructor @Builder
    public static class SignupRequest {
        @NotBlank @Size(min = 2, max = 100)
        private String name;

        @NotBlank @Email
        private String email;

        @NotBlank @Size(min = 8, max = 128)
        private String password;
    }

    @Data @NoArgsConstructor @AllArgsConstructor @Builder
    public static class LoginRequest {
        @NotBlank @Email
        private String email;

        @NotBlank
        private String password;
    }

    @Data @NoArgsConstructor @AllArgsConstructor @Builder
    public static class ForgotPasswordRequest {
        @NotBlank @Email
        private String email;
    }

    @Data @NoArgsConstructor @AllArgsConstructor @Builder
    public static class ResetPasswordRequest {
        @NotBlank private String token;
        @NotBlank @Size(min = 8) private String newPassword;
    }

    @Data @NoArgsConstructor @AllArgsConstructor @Builder
    public static class AuthResponse {
        private String accessToken;
        private String tokenType = "Bearer";
        private UserResponse user;
    }

    @Data @NoArgsConstructor @AllArgsConstructor @Builder
    public static class UserResponse {
        private Long id;
        private String name;
        private String email;
        private String imageUrl;
        private String role;
        private Boolean emailVerified;
        private String provider;

        public static UserResponse fromUser(User user) {
            return UserResponse.builder()
                    .id(user.getId())
                    .name(user.getName())
                    .email(user.getEmail())
                    .imageUrl(user.getImageUrl())
                    .role(user.getRole().name())
                    .emailVerified(user.getEmailVerified())
                    .provider(user.getProvider() != null ? user.getProvider().name() : "LOCAL")
                    .build();
        }
    }

    @Data @NoArgsConstructor @AllArgsConstructor @Builder
    public static class ApiResponse {
        private Boolean success;
        private String message;
        private Object data;

        public static ApiResponse success(String message) {
            return ApiResponse.builder().success(true).message(message).build();
        }
        public static ApiResponse success(String message, Object data) {
            return ApiResponse.builder().success(true).message(message).data(data).build();
        }
        public static ApiResponse error(String message) {
            return ApiResponse.builder().success(false).message(message).build();
        }
    }
}