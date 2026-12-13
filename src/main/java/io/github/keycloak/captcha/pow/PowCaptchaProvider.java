package io.github.keycloak.captcha.pow;

import io.github.keycloak.captcha.spi.CaptchaConfig;
import io.github.keycloak.captcha.spi.CaptchaProvider;
import io.github.keycloak.captcha.spi.CaptchaVerificationResult;
import io.github.keycloak.captcha.spi.CaptchaVerificationResult.FailureReason;
import io.github.keycloak.captcha.spi.PowChallenge;
import io.github.keycloak.captcha.spi.PowSolution;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;

import java.io.IOException;
import java.time.Clock;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;

/**
 * Default {@link CaptchaProvider} implementation using SHA-256 Proof-of-Work
 * (ALTCHA / Anubis style) with HMAC-SHA256 challenge signing and single-use replay protection.
 */
public class PowCaptchaProvider implements CaptchaProvider {

    private static final Logger LOG = Logger.getLogger(PowCaptchaProvider.class);
    private static final String SINGLE_USE_PREFIX = "pow-captcha:";

    private final KeycloakSession session;
    private final byte[] hmacSecret;
    private final CaptchaConfig defaultConfig;
    private final Clock clock;

    public PowCaptchaProvider(KeycloakSession session, byte[] hmacSecret, CaptchaConfig defaultConfig) {
        this(session, hmacSecret, defaultConfig, Clock.systemUTC());
    }

    PowCaptchaProvider(KeycloakSession session, byte[] hmacSecret, CaptchaConfig defaultConfig, Clock clock) {
        this.session = Objects.requireNonNull(session, "session must not be null");
        this.hmacSecret = Objects.requireNonNull(hmacSecret, "hmacSecret must not be null");
        this.defaultConfig = defaultConfig != null ? defaultConfig : CaptchaConfig.defaults();
        this.clock = clock != null ? clock : Clock.systemUTC();
    }

    @Override
    public PowChallenge createChallenge(CaptchaConfig config) {
        CaptchaConfig effective = config != null ? config : defaultConfig;

        String salt = PowCrypto.randomHex(16);
        int secretNumber = PowCrypto.randomInt(effective.getMaxNumber());
        String challengeHash = PowCrypto.sha256Hex(salt + secretNumber);
        long expiresAt = clock.instant().getEpochSecond() + effective.getTtlSeconds();

        String payloadToSign = PowCrypto.buildSignaturePayload(
                PowCrypto.ALGORITHM_SHA256,
                challengeHash,
                salt,
                effective.getMaxNumber(),
                expiresAt
        );
        String signature = PowCrypto.hmacSha256Hex(hmacSecret, payloadToSign);

        SingleUseObjectProvider singleUseObjects = session.singleUseObjects();
        if (singleUseObjects != null) {
            singleUseObjects.put(
                    SINGLE_USE_PREFIX + challengeHash,
                    effective.getTtlSeconds(),
                    Collections.emptyMap()
            );
        }

        LOG.debugf("Created PoW challenge maxNumber=%d ttl=%ds", effective.getMaxNumber(), effective.getTtlSeconds());
        return new PowChallenge(
                PowCrypto.ALGORITHM_SHA256,
                challengeHash,
                salt,
                effective.getMaxNumber(),
                expiresAt,
                signature
        );
    }

    @Override
    public CaptchaVerificationResult verify(String payloadJson) {
        if (payloadJson == null || payloadJson.isBlank()) {
            return CaptchaVerificationResult.failure(FailureReason.MISSING_PAYLOAD, "CAPTCHA payload is missing");
        }

        PowSolution solution;
        try {
            solution = PowSolution.fromJson(payloadJson);
        } catch (IOException e) {
            LOG.debugf(e, "Failed to parse PoW CAPTCHA payload");
            return CaptchaVerificationResult.failure(FailureReason.INVALID_FORMAT, "Invalid CAPTCHA payload format");
        }

        if (solution.getAlgorithm() == null
                || solution.getChallenge() == null
                || solution.getSalt() == null
                || solution.getNumber() == null
                || solution.getMaxNumber() == null
                || solution.getExpiresAt() == null
                || solution.getSignature() == null) {
            return CaptchaVerificationResult.failure(FailureReason.INVALID_FORMAT, "Incomplete CAPTCHA solution");
        }

        if (!PowCrypto.ALGORITHM_SHA256.equalsIgnoreCase(solution.getAlgorithm())) {
            return CaptchaVerificationResult.failure(FailureReason.UNSUPPORTED_ALGORITHM, "Unsupported PoW algorithm");
        }

        long now = clock.instant().getEpochSecond();
        if (solution.getExpiresAt() < now) {
            return CaptchaVerificationResult.failure(FailureReason.EXPIRED, "CAPTCHA challenge has expired");
        }

        String expectedPayload = PowCrypto.buildSignaturePayload(
                PowCrypto.ALGORITHM_SHA256,
                solution.getChallenge(),
                solution.getSalt(),
                solution.getMaxNumber(),
                solution.getExpiresAt()
        );
        String expectedSignature = PowCrypto.hmacSha256Hex(hmacSecret, expectedPayload);
        if (!PowCrypto.constantTimeEquals(expectedSignature, solution.getSignature())) {
            return CaptchaVerificationResult.failure(FailureReason.INVALID_SIGNATURE, "Invalid CAPTCHA signature");
        }

        int number = solution.getNumber();
        int maxNumber = solution.getMaxNumber();
        if (number < 0 || number > maxNumber) {
            return CaptchaVerificationResult.failure(FailureReason.OUT_OF_RANGE, "CAPTCHA solution out of range");
        }

        String computedHash = PowCrypto.sha256Hex(solution.getSalt() + number);
        if (!PowCrypto.constantTimeEquals(computedHash, solution.getChallenge())) {
            return CaptchaVerificationResult.failure(FailureReason.HASH_MISMATCH, "CAPTCHA Proof-of-Work hash mismatch");
        }

        SingleUseObjectProvider singleUseObjects = session.singleUseObjects();
        if (singleUseObjects != null) {
            Map<String, String> consumed = singleUseObjects.get(SINGLE_USE_PREFIX + solution.getChallenge());
            if (consumed == null) {
                return CaptchaVerificationResult.failure(FailureReason.ALREADY_USED, "CAPTCHA challenge already used or unknown");
            }
        }

        LOG.debugf("PoW CAPTCHA verified successfully (clientSolveTimeMs=%s)", solution.getTookMs());
        return CaptchaVerificationResult.success(solution.getTookMs());
    }

    @Override
    public PowChallenge prepareForm(LoginFormsProvider form, CaptchaConfig config) {
        Objects.requireNonNull(form, "form must not be null");
        CaptchaConfig effective = config != null ? config : defaultConfig;
        PowChallenge challenge = createChallenge(effective);

        form.setAttribute("powCaptchaChallengeJson", challenge.toJson());
        form.setAttribute("powCaptchaMode", effective.getMode().name());
        form.setAttribute("powCaptchaAutoSubmit", effective.isAutoSubmit());
        form.setAttribute("powCaptchaFieldName", effective.getFormFieldName());
        return challenge;
    }

    @Override
    public Response challengeResponse(AuthenticationFlowContext context, CaptchaConfig config, String errorMessage) {
        Objects.requireNonNull(context, "context must not be null");
        LoginFormsProvider form = context.form();
        prepareForm(form, config);
        if (errorMessage != null && !errorMessage.isBlank()) {
            form.setError(errorMessage);
        }
        return form.createForm(STANDALONE_TEMPLATE);
    }

    @Override
    public void close() {
        // Nothing to close
    }
}
