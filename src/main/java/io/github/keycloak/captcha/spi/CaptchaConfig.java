package io.github.keycloak.captcha.spi;

import java.util.Map;

/**
 * Configuration parameters for generating and rendering a Proof-of-Work CAPTCHA challenge.
 */
public final class CaptchaConfig {

    public static final String FORM_FIELD_NAME = "pow_captcha_payload";
    public static final int DEFAULT_MAX_NUMBER = 50_000;
    public static final int DEFAULT_TTL_SECONDS = 300;
    public static final int MIN_MAX_NUMBER = 1_000;
    public static final int MAX_ALLOWED_NUMBER = 5_000_000;

    private final int maxNumber;
    private final int ttlSeconds;
    private final CaptchaMode mode;
    private final boolean autoSubmit;
    private final String formFieldName;

    private CaptchaConfig(Builder builder) {
        this.maxNumber = clamp(builder.maxNumber, MIN_MAX_NUMBER, MAX_ALLOWED_NUMBER);
        this.ttlSeconds = Math.max(10, builder.ttlSeconds);
        this.mode = builder.mode != null ? builder.mode : CaptchaMode.AUTO;
        this.autoSubmit = builder.autoSubmit;
        this.formFieldName = (builder.formFieldName != null && !builder.formFieldName.isBlank())
                ? builder.formFieldName
                : FORM_FIELD_NAME;
    }

    public static CaptchaConfig defaults() {
        return builder().build();
    }

    public static CaptchaConfig fromMap(Map<String, String> configMap) {
        if (configMap == null || configMap.isEmpty()) {
            return defaults();
        }
        Builder b = builder();
        b.maxNumber(parseInt(configMap.get("maxNumber"), DEFAULT_MAX_NUMBER));
        b.ttlSeconds(parseInt(configMap.get("ttlSeconds"), DEFAULT_TTL_SECONDS));
        b.mode(CaptchaMode.fromString(configMap.get("mode"), CaptchaMode.AUTO));
        String autoSubmitVal = configMap.get("autoSubmit");
        if (autoSubmitVal != null && !autoSubmitVal.isBlank()) {
            b.autoSubmit(Boolean.parseBoolean(autoSubmitVal));
        }
        return b.build();
    }

    public static Builder builder() {
        return new Builder();
    }

    public int getMaxNumber() {
        return maxNumber;
    }

    public int getTtlSeconds() {
        return ttlSeconds;
    }

    public CaptchaMode getMode() {
        return mode;
    }

    public boolean isAutoSubmit() {
        return autoSubmit;
    }

    public String getFormFieldName() {
        return formFieldName;
    }

    private static int clamp(int val, int min, int max) {
        return Math.max(min, Math.min(max, val));
    }

    private static int parseInt(String raw, int fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    public static final class Builder {
        private int maxNumber = DEFAULT_MAX_NUMBER;
        private int ttlSeconds = DEFAULT_TTL_SECONDS;
        private CaptchaMode mode = CaptchaMode.AUTO;
        private boolean autoSubmit = true;
        private String formFieldName = FORM_FIELD_NAME;

        private Builder() {
        }

        public Builder maxNumber(int maxNumber) {
            this.maxNumber = maxNumber;
            return this;
        }

        public Builder ttlSeconds(int ttlSeconds) {
            this.ttlSeconds = ttlSeconds;
            return this;
        }

        public Builder mode(CaptchaMode mode) {
            this.mode = mode;
            return this;
        }

        public Builder autoSubmit(boolean autoSubmit) {
            this.autoSubmit = autoSubmit;
            return this;
        }

        public Builder formFieldName(String formFieldName) {
            this.formFieldName = formFieldName;
            return this;
        }

        public CaptchaConfig build() {
            return new CaptchaConfig(this);
        }
    }
}
