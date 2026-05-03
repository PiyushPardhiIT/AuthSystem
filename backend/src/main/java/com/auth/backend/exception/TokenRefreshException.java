package com.auth.backend.exception;
class TokenRefreshException extends RuntimeException {
    public TokenRefreshException(String token, String msg) { super(msg); }
}

