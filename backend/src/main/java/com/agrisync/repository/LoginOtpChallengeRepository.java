package com.agrisync.repository;

import com.agrisync.entity.LoginOtpChallenge;
import com.agrisync.enums.OtpPurpose;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;

public interface LoginOtpChallengeRepository extends JpaRepository<LoginOtpChallenge, Long> {
    Optional<LoginOtpChallenge> findTopByEmailIgnoreCaseAndPurposeAndConsumedAtIsNullAndInvalidatedFalseOrderByCreatedAtDesc(
            String email, OtpPurpose purpose
    );

    Optional<LoginOtpChallenge> findByChallengeTokenHashAndConsumedAtIsNullAndInvalidatedFalse(String challengeTokenHash);

    Optional<LoginOtpChallenge> findTopByEmailIgnoreCaseAndPurposeOrderByCreatedAtDesc(String email, OtpPurpose purpose);

    @Modifying
    @Query("UPDATE LoginOtpChallenge c SET c.invalidated = true WHERE LOWER(c.email) = LOWER(:email) AND c.purpose = :purpose AND c.consumedAt IS NULL AND c.invalidated = false")
    int invalidateActiveChallenges(@Param("email") String email, @Param("purpose") OtpPurpose purpose);

    @Modifying
    @Query("DELETE FROM LoginOtpChallenge c WHERE c.expiresAt < :cutoff")
    int deleteExpiredBefore(@Param("cutoff") Instant cutoff);
}
