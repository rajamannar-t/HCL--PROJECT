package com.agrisync.service;

import com.agrisync.config.AppProperties;
import com.agrisync.entity.LoginOtpChallenge;
import com.agrisync.entity.User;
import com.agrisync.enums.OtpPurpose;
import com.agrisync.exception.BadRequestException;
import com.agrisync.repository.LoginOtpChallengeRepository;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;

@Service
public class OtpService {
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final LoginOtpChallengeRepository otpRepository;
    private final OtpDeliveryService deliveryService;
    private final AppProperties properties;

    public OtpService(
            LoginOtpChallengeRepository otpRepository,
            OtpDeliveryService deliveryService,
            AppProperties properties) {
        this.otpRepository = otpRepository;
        this.deliveryService = deliveryService;
        this.properties = properties;
    }

    @Transactional
    public IssuedChallenge issueChallenge(String email, User user, OtpPurpose purpose, boolean enforceCooldown) {
        String normalizedEmail = email.trim().toLowerCase();
        int cooldownSeconds = Math.max(15, properties.getOtp().getResendCooldownSeconds());

        if (enforceCooldown) {
            Optional<LoginOtpChallenge> latest = otpRepository
                    .findTopByEmailIgnoreCaseAndPurposeOrderByCreatedAtDesc(normalizedEmail, purpose);
            if (latest.isPresent() && latest.get().getCreatedAt() != null) {
                Instant allowedAt = latest.get().getCreatedAt().plusSeconds(cooldownSeconds);
                if (allowedAt.isAfter(Instant.now())) {
                    long wait = Math.max(1, Duration.between(Instant.now(), allowedAt).toSeconds());
                    throw new BadRequestException("Please wait " + wait + " seconds before requesting another code.");
                }
            }
        }

        // Invalidate any previous unused challenges for this email and purpose
        otpRepository.invalidateActiveChallenges(normalizedEmail, purpose);

        String code = generateSixDigitCode();
        String challengeToken = generateChallengeToken();
        int expirationSeconds = Math.max(60, properties.getOtp().getExpirationSeconds());
        int maxAttempts = Math.max(3, properties.getOtp().getMaxAttempts());

        LoginOtpChallenge entity = new LoginOtpChallenge();
        entity.setUser(user);
        entity.setEmail(normalizedEmail);
        entity.setPurpose(purpose);
        entity.setCodeHash(sha256Hex(normalizedEmail + ":" + purpose.name() + ":" + code));
        entity.setChallengeTokenHash(sha256Hex(challengeToken));
        entity.setAttempts(0);
        entity.setMaxAttempts(maxAttempts);
        entity.setExpiresAt(Instant.now().plusSeconds(expirationSeconds));
        otpRepository.save(entity);

        if (user != null && user.isActive() && !user.isSuspended()) {
            deliveryService.sendOtp(normalizedEmail, code, purpose, expirationSeconds);
        }

        return new IssuedChallenge(challengeToken, OtpDeliveryService.maskEmail(normalizedEmail), expirationSeconds, cooldownSeconds);
    }

    @Transactional
    public LoginOtpChallenge verifyLoginOtp(String email, String code) {
        String normalizedEmail = email.trim().toLowerCase();
        LoginOtpChallenge challenge = otpRepository
                .findTopByEmailIgnoreCaseAndPurposeAndConsumedAtIsNullAndInvalidatedFalseOrderByCreatedAtDesc(
                        normalizedEmail, OtpPurpose.LOGIN)
                .orElseThrow(() -> new BadRequestException("Invalid or expired verification code."));
        return verifyAndConsume(challenge, normalizedEmail, OtpPurpose.LOGIN, code);
    }

    @Transactional
    public LoginOtpChallenge verifyTwoFactorChallenge(String challengeToken, String code) {
        if (challengeToken == null || challengeToken.isBlank()) {
            throw new BadRequestException("Verification session token is required.");
        }
        String tokenHash = sha256Hex(challengeToken.trim());
        LoginOtpChallenge challenge = otpRepository
                .findByChallengeTokenHashAndConsumedAtIsNullAndInvalidatedFalse(tokenHash)
                .orElseThrow(() -> new BadRequestException("Verification session expired. Please sign in again."));
        if (challenge.getPurpose() != OtpPurpose.TWO_FACTOR) {
            throw new BadRequestException("Invalid verification challenge.");
        }
        return verifyAndConsume(challenge, challenge.getEmail(), OtpPurpose.TWO_FACTOR, code);
    }

    private LoginOtpChallenge verifyAndConsume(LoginOtpChallenge challenge, String email, OtpPurpose purpose, String code) {
        if (challenge.getExpiresAt().isBefore(Instant.now())) {
            challenge.setInvalidated(true);
            otpRepository.save(challenge);
            throw new BadRequestException("Verification code has expired. Please request a new code.");
        }
        if (challenge.getAttempts() >= challenge.getMaxAttempts()) {
            challenge.setInvalidated(true);
            otpRepository.save(challenge);
            throw new BadRequestException("Too many incorrect attempts. Please request a new code.");
        }

        String sanitizedCode = code == null ? "" : code.trim();
        String expectedHash = challenge.getCodeHash();
        String actualHash = sha256Hex(email + ":" + purpose.name() + ":" + sanitizedCode);

        boolean matched = MessageDigest.isEqual(
                expectedHash.getBytes(StandardCharsets.UTF_8),
                actualHash.getBytes(StandardCharsets.UTF_8)
        );

        if (!matched) {
            int nextAttempts = challenge.getAttempts() + 1;
            challenge.setAttempts(nextAttempts);
            if (nextAttempts >= challenge.getMaxAttempts()) {
                challenge.setInvalidated(true);
            }
            otpRepository.save(challenge);
            throw new BadRequestException("Invalid verification code.");
        }

        challenge.setConsumedAt(Instant.now());
        challenge.setInvalidated(true);
        return otpRepository.save(challenge);
    }

    @Scheduled(cron = "0 0 * * * *")
    @Transactional
    public void cleanupExpiredChallenges() {
        otpRepository.deleteExpiredBefore(Instant.now().minus(Duration.ofHours(1)));
    }

    private String generateSixDigitCode() {
        int num = SECURE_RANDOM.nextInt(900_000) + 100_000;
        return String.valueOf(num);
    }

    private String generateChallengeToken() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String sha256Hex(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable.", ex);
        }
    }

    public record IssuedChallenge(String challengeToken, String maskedEmail, int expiresInSeconds, int resendAfterSeconds) {}
}
