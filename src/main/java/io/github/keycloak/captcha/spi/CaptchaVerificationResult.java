package io.github.keycloak.captcha.spi;

/**
 * Outcome of verifying a Proof-of-Work CAPTCHA solution.
 */
public final class CaptchaVerificationResult {

    public enum FailureReason {
        NONE,
        MISSING_PAYLOAD,
        INVALID_FORMAT,
        UNSUPPORTED_ALGORITHM,
        EXPIRED,
        INVALID_SIGNATURE,
        ALREADY_USED,
        OUT_OF_RANGE,
        HASH_MISMATCH
    }

    private final boolean valid;
    private final FailureReason failureReason;
    private final String message;
    private final Long clientSolveTimeMs;

    private CaptchaVerificationResult(boolean valid, FailureReason failureReason, String message, Long clientSolveTimeMs) {
        this.valid = valid;
        this.failureReason = failureReason;
        this.message = message;
        this.clientSolveTimeMs = clientSolveTimeMs;
    }

    public static CaptchaVerificationResult success(Long clientSolveTimeMs) {
        return new CaptchaVerificationResult(true, FailureReason.NONE, "CAPTCHA verified", clientSolveTimeMs);
    }

    public static CaptchaVerificationResult failure(FailureReason reason, String message) {
        return new CaptchaVerificationResult(false, reason, message, null);
    }

    public boolean isValid() {
        return valid;
    }

    public FailureReason getFailureReason() {
        return failureReason;
    }

    public String getMessage() {
        return message;
    }

    public Long getClientSolveTimeMs() {
        return clientSolveTimeMs;
    }
}
