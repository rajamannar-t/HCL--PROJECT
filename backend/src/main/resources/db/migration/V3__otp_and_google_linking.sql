-- AgriSync V3 Migration: OTP-based login security & Google account linking

ALTER TABLE users
    ADD COLUMN google_sub VARCHAR(128) NULL,
    ADD COLUMN google_email VARCHAR(160) NULL,
    ADD COLUMN google_linked_at TIMESTAMP NULL,
    ADD COLUMN has_password BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN two_factor_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD CONSTRAINT uk_users_google_sub UNIQUE (google_sub);

CREATE TABLE login_otp_challenges (
    id BIGINT NOT NULL AUTO_INCREMENT,
    user_id BIGINT NULL,
    email VARCHAR(160) NOT NULL,
    purpose VARCHAR(32) NOT NULL,
    code_hash VARCHAR(128) NOT NULL,
    challenge_token_hash VARCHAR(128) NULL,
    attempts INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    expires_at TIMESTAMP NOT NULL,
    consumed_at TIMESTAMP NULL,
    invalidated BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    CONSTRAINT fk_otp_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    INDEX idx_otp_email_purpose_created (email, purpose, created_at),
    INDEX idx_otp_challenge_hash (challenge_token_hash),
    INDEX idx_otp_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
