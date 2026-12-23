package com.agrisync.controller;

import com.agrisync.dto.request.AuthRequests.ChangePasswordRequest;
import com.agrisync.dto.request.AuthRequests.GoogleAuthRequest;
import com.agrisync.dto.request.AuthRequests.LoginRequest;
import com.agrisync.dto.request.AuthRequests.OtpRequest;
import com.agrisync.dto.request.AuthRequests.OtpVerifyRequest;
import com.agrisync.dto.request.AuthRequests.RegisterRequest;
import com.agrisync.dto.request.AuthRequests.TwoFactorToggleRequest;
import com.agrisync.dto.response.ApiResponse;
import com.agrisync.dto.response.DomainResponses.AuthResponse;
import com.agrisync.dto.response.DomainResponses.OtpDispatchResponse;
import com.agrisync.dto.response.DomainResponses.UserProfileResponse;
import com.agrisync.security.CurrentUser;
import com.agrisync.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {
    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    public ResponseEntity<ApiResponse<AuthResponse>> register(@Valid @RequestBody RegisterRequest req) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(ApiResponse.ok("Account created successfully.", authService.register(req)));
    }

    @PostMapping("/login")
    public ApiResponse<AuthResponse> login(@Valid @RequestBody LoginRequest req) {
        AuthResponse response = authService.login(req);
        String message = response.requiresOtp()
                ? "Enter the 6-digit verification code sent to your email."
                : "Signed in successfully.";
        return ApiResponse.ok(message, response);
    }

    @PostMapping("/otp/request")
    public ApiResponse<OtpDispatchResponse> requestOtp(@Valid @RequestBody OtpRequest req) {
        return ApiResponse.ok(
                "If an account matches that email, a 6-digit verification code has been sent.",
                authService.requestLoginOtp(req)
        );
    }

    @PostMapping("/otp/verify")
    public ApiResponse<AuthResponse> verifyOtp(@Valid @RequestBody OtpVerifyRequest req) {
        return ApiResponse.ok("Verified and signed in successfully.", authService.verifyOtp(req));
    }

    @PostMapping("/otp/toggle")
    public ApiResponse<UserProfileResponse> toggleTwoFactor(@Valid @RequestBody TwoFactorToggleRequest req) {
        UserProfileResponse updated = authService.toggleTwoFactor(CurrentUser.id(), req);
        String message = updated.twoFactorEnabled()
                ? "Two-factor email OTP enabled."
                : "Two-factor email OTP disabled.";
        return ApiResponse.ok(message, updated);
    }

    @PostMapping("/google")
    public ApiResponse<AuthResponse> loginWithGoogle(@Valid @RequestBody GoogleAuthRequest req) {
        return ApiResponse.ok("Signed in with Google successfully.", authService.loginWithGoogle(req));
    }

    @PostMapping("/google/link")
    public ApiResponse<UserProfileResponse> linkGoogle(@Valid @RequestBody GoogleAuthRequest req) {
        return ApiResponse.ok("Google account linked successfully.", authService.linkGoogleAccount(CurrentUser.id(), req));
    }

    @PostMapping("/google/unlink")
    public ApiResponse<UserProfileResponse> unlinkGoogle() {
        return ApiResponse.ok("Google account unlinked.", authService.unlinkGoogleAccount(CurrentUser.id()));
    }

    @PostMapping("/logout")
    public ApiResponse<Void> logout() {
        authService.logout(CurrentUser.id());
        return ApiResponse.ok("Signed out and token invalidated.", null);
    }

    @PostMapping("/change-password")
    public ApiResponse<AuthResponse> changePassword(@Valid @RequestBody ChangePasswordRequest req) {
        return ApiResponse.ok("Password updated. Previous sessions have been invalidated.",
                authService.changePassword(CurrentUser.id(), req));
    }

    @GetMapping("/me")
    public ApiResponse<UserProfileResponse> me() {
        return ApiResponse.ok(authService.getCurrentProfile(CurrentUser.id()));
    }
}
