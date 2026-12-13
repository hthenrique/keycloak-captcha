package io.github.keycloak.captcha.spi;

/**
 * UI behavior mode for the Proof-of-Work CAPTCHA widget/screen.
 */
public enum CaptchaMode {
    /**
     * Automatically solves the PoW challenge in a background Web Worker as soon as the page loads.
     * Ideal for invisible frictionless protection (Anubis-style).
     */
    AUTO,

    /**
     * Displays an interactive verification checkbox ("I'm not a robot") that triggers
     * the background PoW solver when clicked (ALTCHA-style).
     */
    CHECKBOX;

    public static CaptchaMode fromString(String value, CaptchaMode fallback) {
        if (value == null || value.isBlank()) {
            return fallback;
        }
        for (CaptchaMode mode : values()) {
            if (mode.name().equalsIgnoreCase(value.trim())) {
                return mode;
            }
        }
        return fallback;
    }
}
