package com.agrisync.service;

import com.agrisync.config.AppProperties;
import com.agrisync.enums.OtpPurpose;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Map;

@Service
public class OtpDeliveryService {
    private static final Logger log = LoggerFactory.getLogger(OtpDeliveryService.class);

    private final RestClient otpWebhookRestClient;
    private final AppProperties properties;

    public OtpDeliveryService(
            @Qualifier("otpWebhookRestClient") RestClient otpWebhookRestClient,
            AppProperties properties) {
        this.otpWebhookRestClient = otpWebhookRestClient;
        this.properties = properties;
    }

    public void sendOtp(String email, String code, OtpPurpose purpose, int expiresInSeconds) {
        String webhookUrl = properties.getOtp().getDeliveryWebhookUrl();
        if (webhookUrl == null || webhookUrl.isBlank()) {
            // Do not leak the plaintext OTP code in API responses; log only delivery notice.
            log.warn("OTP delivery webhook (OTP_DELIVERY_WEBHOOK_URL) is not configured; unable to deliver {} OTP to {}",
                    purpose, maskEmail(email));
            return;
        }

        URI uri = validateOutboundUri(webhookUrl.trim());
        String token = properties.getOtp().getDeliveryWebhookToken();
        String subject = purpose == OtpPurpose.TWO_FACTOR
                ? "Your AgriSync two-factor verification code"
                : "Your AgriSync sign-in code";

        Map<String, Object> body = Map.of(
                "to", email,
                "subject", subject,
                "purpose", purpose.name(),
                "code", code,
                "expiresInSeconds", expiresInSeconds,
                "text", "Your AgriSync one-time code is " + code + ". It expires in " + (expiresInSeconds / 60) + " minutes."
        );

        try {
            RestClient.RequestBodySpec req = otpWebhookRestClient.post()
                    .uri(uri)
                    .contentType(MediaType.APPLICATION_JSON);
            if (token != null && !token.isBlank()) {
                req.header(HttpHeaders.AUTHORIZATION, "Bearer " + token.trim());
            }
            req.body(body).retrieve().toBodilessEntity();
            log.info("Dispatched {} OTP delivery request for {}", purpose, maskEmail(email));
        } catch (RestClientException ex) {
            log.error("Failed to dispatch OTP delivery webhook for {}", maskEmail(email), ex);
        }
    }

    private URI validateOutboundUri(String rawUrl) {
        URI uri = URI.create(rawUrl);
        String scheme = uri.getScheme();
        if (scheme == null || !"https".equalsIgnoreCase(scheme)) {
            throw new IllegalStateException("OTP_DELIVERY_WEBHOOK_URL must use https://");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new IllegalStateException("OTP_DELIVERY_WEBHOOK_URL host is missing.");
        }
        String lower = host.toLowerCase();
        if (lower.equals("localhost") || lower.endsWith(".local")) {
            throw new IllegalStateException("OTP_DELIVERY_WEBHOOK_URL cannot target localhost.");
        }
        try {
            InetAddress addr = InetAddress.getByName(host);
            if (addr.isLoopbackAddress() || addr.isLinkLocalAddress() || addr.isSiteLocalAddress() || addr.isAnyLocalAddress()) {
                throw new IllegalStateException("OTP_DELIVERY_WEBHOOK_URL cannot target private or loopback networks.");
            }
        } catch (UnknownHostException ex) {
            throw new IllegalStateException("Unable to resolve OTP_DELIVERY_WEBHOOK_URL host.");
        }
        return uri;
    }

    public static String maskEmail(String email) {
        if (email == null || !email.contains("@")) return "***";
        String[] parts = email.split("@", 2);
        String local = parts[0];
        String domain = parts[1];
        String maskedLocal = local.length() <= 2
                ? local.charAt(0) + "***"
                : local.substring(0, 2) + "***";
        return maskedLocal + "@" + domain;
    }
}
