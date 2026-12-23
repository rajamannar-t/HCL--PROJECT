package com.agrisync.service;

import com.agrisync.dto.request.AuthRequests.*;
import com.agrisync.dto.response.DomainResponses.AuthResponse;
import com.agrisync.dto.response.DomainResponses.OtpDispatchResponse;
import com.agrisync.dto.response.DomainResponses.UserProfileResponse;
import com.agrisync.entity.LoginOtpChallenge;
import com.agrisync.entity.Role;
import com.agrisync.entity.User;
import com.agrisync.entity.UserProfile;
import com.agrisync.entity.Village;
import com.agrisync.enums.OtpPurpose;
import com.agrisync.enums.RoleName;
import com.agrisync.exception.BadRequestException;
import com.agrisync.exception.ConflictException;
import com.agrisync.exception.ForbiddenException;
import com.agrisync.exception.ResourceNotFoundException;
import com.agrisync.mapper.EntityMapper;
import com.agrisync.repository.RoleRepository;
import com.agrisync.repository.UserProfileRepository;
import com.agrisync.repository.UserRepository;
import com.agrisync.repository.VillageRepository;
import com.agrisync.security.CustomUserDetails;
import com.agrisync.security.JwtService;
import com.agrisync.service.GoogleTokenVerifierService.GoogleIdentity;
import com.agrisync.service.OtpService.IssuedChallenge;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;

@Service
public class AuthService {
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final UserProfileRepository userProfileRepository;
    private final VillageRepository villageRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final EntityMapper mapper;
    private final OtpService otpService;
    private final GoogleTokenVerifierService googleTokenVerifier;

    public AuthService(UserRepository userRepository,
                       RoleRepository roleRepository,
                       UserProfileRepository userProfileRepository,
                       VillageRepository villageRepository,
                       PasswordEncoder passwordEncoder,
                       AuthenticationManager authenticationManager,
                       JwtService jwtService,
                       EntityMapper mapper,
                       OtpService otpService,
                       GoogleTokenVerifierService googleTokenVerifier) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.userProfileRepository = userProfileRepository;
        this.villageRepository = villageRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.mapper = mapper;
        this.otpService = otpService;
        this.googleTokenVerifier = googleTokenVerifier;
    }

    @Transactional
    public AuthResponse register(RegisterRequest req) {
        if (req.role() == RoleName.ADMIN) {
            throw new ForbiddenException("Admin accounts cannot be created via public registration.");
        }
        String normalizedEmail = req.email().trim().toLowerCase();
        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            throw new ConflictException("An account with this email already exists.");
        }

        Role role = roleRepository.findByName(req.role())
                .orElseThrow(() -> new BadRequestException("Requested role is not configured."));

        Village village = null;
        if (req.villageId() != null) {
            village = villageRepository.findDetailedById(req.villageId())
                    .orElseThrow(() -> new ResourceNotFoundException("Selected village not found."));
        }

        User user = new User();
        user.setEmail(normalizedEmail);
        user.setPasswordHash(passwordEncoder.encode(req.password()));
        user.setHasPassword(true);
        user.setRole(role);
        user.setActive(true);
        user.setSuspended(false);
        user.setLastLoginAt(Instant.now());
        User saved = userRepository.save(user);

        UserProfile profile = new UserProfile();
        profile.setUser(saved);
        profile.setFullName(req.fullName().trim());
        profile.setPhone(req.phone().trim());
        profile.setVillage(village);
        profile.setAddressLine(req.addressLine());
        profile.setOrganizationName(req.organizationName());
        profile.setPreferredLanguage("en");
        userProfileRepository.save(profile);
        saved.setProfile(profile);

        return issueSession(saved);
    }

    @Transactional
    public AuthResponse login(LoginRequest req) {
        String normalizedEmail = req.email().trim().toLowerCase();
        authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(normalizedEmail, req.password()));
        User user = userRepository.findByEmailIgnoreCase(normalizedEmail)
                .orElseThrow(() -> new ResourceNotFoundException("User account not found."));

        if (user.isTwoFactorEnabled()) {
            IssuedChallenge challenge = otpService.issueChallenge(user.getEmail(), user, OtpPurpose.TWO_FACTOR, false);
            return new AuthResponse(
                    null,
                    0L,
                    null,
                    true,
                    challenge.challengeToken(),
                    challenge.maskedEmail(),
                    challenge.expiresInSeconds(),
                    challenge.resendAfterSeconds()
            );
        }

        user.setLastLoginAt(Instant.now());
        userRepository.save(user);
        return issueSession(user);
    }

    @Transactional
    public OtpDispatchResponse requestLoginOtp(OtpRequest req) {
        String normalizedEmail = req.email().trim().toLowerCase();
        Optional<User> userOpt = userRepository.findByEmailIgnoreCase(normalizedEmail);
        // Always issue/mask response uniformly to avoid revealing whether an email exists.
        IssuedChallenge challenge = otpService.issueChallenge(
                normalizedEmail,
                userOpt.orElse(null),
                OtpPurpose.LOGIN,
                true
        );
        return new OtpDispatchResponse(
                challenge.maskedEmail(),
                challenge.expiresInSeconds(),
                challenge.resendAfterSeconds()
        );
    }

    @Transactional
    public AuthResponse verifyOtp(OtpVerifyRequest req) {
        LoginOtpChallenge challenge;
        if (req.challengeToken() != null && !req.challengeToken().isBlank()) {
            challenge = otpService.verifyTwoFactorChallenge(req.challengeToken(), req.code());
        } else if (req.email() != null && !req.email().isBlank()) {
            challenge = otpService.verifyLoginOtp(req.email(), req.code());
        } else {
            throw new BadRequestException("Provide either your email address or active verification challenge.");
        }

        User user = challenge.getUser();
        if (user == null) {
            throw new BadRequestException("Invalid or expired verification code.");
        }
        User detailed = userRepository.findDetailedById(user.getId())
                .orElseThrow(() -> new BadRequestException("Invalid or expired verification code."));
        if (!detailed.isActive() || detailed.isSuspended()) {
            throw new ForbiddenException("This account is inactive or suspended.");
        }
        detailed.setLastLoginAt(Instant.now());
        userRepository.save(detailed);
        return issueSession(detailed);
    }

    @Transactional
    public UserProfileResponse toggleTwoFactor(Long userId, TwoFactorToggleRequest req) {
        User user = userRepository.findDetailedById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found."));
        if (user.isHasPassword() && !Boolean.TRUE.equals(req.enabled())) {
            if (req.currentPassword() == null || !passwordEncoder.matches(req.currentPassword(), user.getPasswordHash())) {
                throw new BadRequestException("Enter your current password to disable two-factor verification.");
            }
        }
        user.setTwoFactorEnabled(Boolean.TRUE.equals(req.enabled()));
        User saved = userRepository.save(user);
        return mapper.toUserProfile(saved);
    }

    @Transactional
    public AuthResponse loginWithGoogle(GoogleAuthRequest req) {
        GoogleIdentity identity = googleTokenVerifier.verify(req.idToken());

        // 1. Existing Google-linked account
        Optional<User> linkedOpt = userRepository.findByGoogleSub(identity.sub());
        if (linkedOpt.isPresent()) {
            User linked = linkedOpt.get();
            if (!linked.isActive() || linked.isSuspended()) {
                throw new ForbiddenException("This account is inactive or suspended.");
            }
            linked.setGoogleEmail(identity.email());
            linked.setLastLoginAt(Instant.now());
            userRepository.save(linked);
            return issueSession(linked);
        }

        // 2. Refuse silent auto-linking to an existing password account
        if (userRepository.existsByEmailIgnoreCase(identity.email())) {
            throw new ConflictException(
                    "An AgriSync account already uses this email. Sign in with your password or Email OTP, then link your Google account in Profile & Security."
            );
        }

        // 3. Provision a new non-ADMIN account linked directly to Google
        RoleName targetRole = req.role() != null ? req.role() : RoleName.FARMER;
        if (targetRole == RoleName.ADMIN) {
            throw new ForbiddenException("Admin accounts cannot be created via Google sign-in.");
        }
        Role role = roleRepository.findByName(targetRole)
                .orElseThrow(() -> new BadRequestException("Requested role is not configured."));

        User user = new User();
        user.setEmail(identity.email());
        user.setPasswordHash(passwordEncoder.encode(generateUnusablePassword()));
        user.setHasPassword(false);
        user.setRole(role);
        user.setActive(true);
        user.setSuspended(false);
        user.setGoogleSub(identity.sub());
        user.setGoogleEmail(identity.email());
        user.setGoogleLinkedAt(Instant.now());
        user.setLastLoginAt(Instant.now());
        User saved = userRepository.save(user);

        UserProfile profile = new UserProfile();
        profile.setUser(saved);
        profile.setFullName(identity.name());
        profile.setPhone("0000000000");
        profile.setPreferredLanguage("en");
        userProfileRepository.save(profile);
        saved.setProfile(profile);

        return issueSession(saved);
    }

    @Transactional
    public UserProfileResponse linkGoogleAccount(Long userId, GoogleAuthRequest req) {
        User user = userRepository.findDetailedById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found."));
        GoogleIdentity identity = googleTokenVerifier.verify(req.idToken());

        Optional<User> otherOwner = userRepository.findByGoogleSub(identity.sub());
        if (otherOwner.isPresent() && !otherOwner.get().getId().equals(user.getId())) {
            throw new ConflictException("This Google account is already linked to another AgriSync user.");
        }

        user.setGoogleSub(identity.sub());
        user.setGoogleEmail(identity.email());
        user.setGoogleLinkedAt(Instant.now());
        User saved = userRepository.save(user);
        return mapper.toUserProfile(saved);
    }

    @Transactional
    public UserProfileResponse unlinkGoogleAccount(Long userId) {
        User user = userRepository.findDetailedById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found."));
        if (user.getGoogleSub() == null || user.getGoogleSub().isBlank()) {
            throw new BadRequestException("No Google account is currently linked.");
        }
        if (!user.isHasPassword()) {
            throw new BadRequestException("Set a password in Profile & Security before unlinking your Google account to avoid lockout.");
        }
        user.setGoogleSub(null);
        user.setGoogleEmail(null);
        user.setGoogleLinkedAt(null);
        User saved = userRepository.save(user);
        return mapper.toUserProfile(saved);
    }

    @Transactional
    public void logout(Long userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found."));
        user.setTokenVersion(user.getTokenVersion() + 1);
        userRepository.save(user);
    }

    @Transactional
    public AuthResponse changePassword(Long userId, ChangePasswordRequest req) {
        User user = userRepository.findDetailedById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found."));
        if (user.isHasPassword()) {
            if (req.currentPassword() == null || !passwordEncoder.matches(req.currentPassword(), user.getPasswordHash())) {
                throw new BadRequestException("Current password is incorrect.");
            }
            if (passwordEncoder.matches(req.newPassword(), user.getPasswordHash())) {
                throw new BadRequestException("New password must differ from current password.");
            }
        }
        user.setPasswordHash(passwordEncoder.encode(req.newPassword()));
        user.setHasPassword(true);
        user.setTokenVersion(user.getTokenVersion() + 1);
        User saved = userRepository.save(user);
        return issueSession(saved);
    }

    @Transactional(readOnly = true)
    public UserProfileResponse getCurrentProfile(Long userId) {
        User user = userRepository.findDetailedById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found."));
        return mapper.toUserProfile(user);
    }

    @Transactional
    public UserProfileResponse updateProfile(Long userId, UpdateProfileRequest req) {
        User user = userRepository.findDetailedById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found."));
        UserProfile profile = user.getProfile();
        if (profile == null) {
            profile = new UserProfile();
            profile.setUser(user);
            user.setProfile(profile);
        }
        profile.setFullName(req.fullName().trim());
        profile.setPhone(req.phone().trim());
        profile.setAddressLine(req.addressLine());
        profile.setOrganizationName(req.organizationName());
        if (req.preferredLanguage() != null && !req.preferredLanguage().isBlank()) {
            profile.setPreferredLanguage(req.preferredLanguage().trim());
        }
        if (req.villageId() != null) {
            Village v = villageRepository.findDetailedById(req.villageId())
                    .orElseThrow(() -> new ResourceNotFoundException("Selected village not found."));
            profile.setVillage(v);
        }
        userProfileRepository.save(profile);
        return mapper.toUserProfile(user);
    }

    private AuthResponse issueSession(User user) {
        CustomUserDetails details = new CustomUserDetails(user);
        String token = jwtService.generateToken(details);
        return new AuthResponse(token, jwtService.getExpirationMs(), mapper.toUserProfile(user));
    }

    private String generateUnusablePassword() {
        byte[] random = new byte[32];
        SECURE_RANDOM.nextBytes(random);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(random);
    }
}
