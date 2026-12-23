package com.agrisync.service;

import com.agrisync.config.AppProperties;
import com.agrisync.exception.BadRequestException;
import com.agrisync.exception.ExternalServiceException;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.time.Instant;
import java.util.Set;

@Service
public class GoogleTokenVerifierService {
    private static final Set<String> VALID_ISSUERS = Set.of(
            "https://accounts.google.com",
            "accounts.google.com"
    );

    private final RestClient googleAuthRestClient;
    private final AppProperties properties;

    public GoogleTokenVerifierService(
            @Qualifier("googleAuthRestClient") RestClient googleAuthRestClient,
            AppProperties properties) {
        this.googleAuthRestClient = googleAuthRestClient;
        this.properties = properties;
    }

    public GoogleIdentity verify(String idToken) {
        if (idToken == null || idToken.isBlank()) {
            throw new BadRequestException("Google ID token is required.");
        }
        String expectedClientId = properties.getGoogle().getClientId();
        if (expectedClientId == null || expectedClientId.isBlank()) {
            throw new BadRequestException("Google Sign-In is not configured on the server. Set GOOGLE_CLIENT_ID.");
        }

        TokenInfoResponse payload;
        try {
            payload = googleAuthRestClient.get()
                    .uri(uriBuilder -> uriBuilder
                            .path("/tokeninfo")
                            .queryParam("id_token", idToken.trim())
                            .build())
                    .retrieve()
                    .body(TokenInfoResponse.class);
        } catch (RestClientException ex) {
            throw new ExternalServiceException("Unable to verify Google account token right now.");
        }

        if (payload == null || payload.sub() == null || payload.sub().isBlank()) {
            throw new BadRequestException("Invalid Google ID token.");
        }
        if (!expectedClientId.trim().equals(payload.aud())) {
            throw new BadRequestException("Google token audience does not match this application.");
        }
        if (payload.iss() == null || !VALID_ISSUERS.contains(payload.iss())) {
            throw new BadRequestException("Google token issuer is not trusted.");
        }
        if (!"true".equalsIgnoreCase(payload.emailVerified()) || payload.email() == null || payload.email().isBlank()) {
            throw new BadRequestException("Your Google account must have a verified email address.");
        }
        if (payload.exp() == null) {
            throw new BadRequestException("Google token expiration is missing.");
        }
        long expEpoch;
        try {
            expEpoch = Long.parseLong(payload.exp());
        } catch (NumberFormatException ex) {
            throw new BadRequestException("Google token expiration is invalid.");
        }
        if (Instant.ofEpochSecond(expEpoch).isBefore(Instant.now())) {
            throw new BadRequestException("Google ID token has expired. Please try again.");
        }

        String displayName = (payload.name() != null && !payload.name().isBlank())
                ? payload.name().trim()
                : payload.email().split("@")[0];
        return new GoogleIdentity(
                payload.sub().trim(),
                payload.email().trim().toLowerCase(),
                displayName
        );
    }

    public record GoogleIdentity(String sub, String email, String name) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    private record TokenInfoResponse(
            String sub,
            String aud,
            String iss,
            String email,
            @JsonProperty("email_verified") String emailVerified,
            String name,
            String exp
    ) {}
}
