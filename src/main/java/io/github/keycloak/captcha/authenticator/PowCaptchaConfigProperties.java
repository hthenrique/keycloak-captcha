package io.github.keycloak.captcha.authenticator;

import io.github.keycloak.captcha.spi.CaptchaConfig;
import io.github.keycloak.captcha.spi.CaptchaMode;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

/**
 * Shared configuration metadata for PoW CAPTCHA Authenticator and FormAction factories.
 */
final class PowCaptchaConfigProperties {

    private PowCaptchaConfigProperties() {
    }

    static List<ProviderConfigProperty> buildProperties(boolean includeAutoSubmit) {
        ProviderConfigProperty maxNumber = new ProviderConfigProperty(
                "maxNumber",
                "PoW Difficulty (maxNumber)",
                "Maximum search space for SHA-256 Proof-of-Work. ~50000 takes ~150-250ms in a modern browser.",
                ProviderConfigProperty.STRING_TYPE,
                String.valueOf(CaptchaConfig.DEFAULT_MAX_NUMBER)
        );

        ProviderConfigProperty ttlSeconds = new ProviderConfigProperty(
                "ttlSeconds",
                "Challenge TTL (seconds)",
                "How long a generated PoW challenge remains valid before expiring.",
                ProviderConfigProperty.STRING_TYPE,
                String.valueOf(CaptchaConfig.DEFAULT_TTL_SECONDS)
        );

        ProviderConfigProperty mode = new ProviderConfigProperty(
                "mode",
                "Verification Mode",
                "AUTO solves invisibly on page load (Anubis-style). CHECKBOX requires clicking 'I am not a robot' (ALTCHA-style).",
                ProviderConfigProperty.LIST_TYPE,
                CaptchaMode.AUTO.name(),
                CaptchaMode.AUTO.name(), CaptchaMode.CHECKBOX.name()
        );

        if (!includeAutoSubmit) {
            return List.of(maxNumber, ttlSeconds, mode);
        }

        ProviderConfigProperty autoSubmit = new ProviderConfigProperty(
                "autoSubmit",
                "Auto-submit on solve",
                "Automatically submit the form once the browser solves the PoW challenge (recommended for AUTO mode).",
                ProviderConfigProperty.BOOLEAN_TYPE,
                "true"
        );

        return List.of(maxNumber, ttlSeconds, mode, autoSubmit);
    }

    static CaptchaConfig resolveConfig(AuthenticatorConfigModel configModel, boolean defaultAutoSubmit) {
        if (configModel == null || configModel.getConfig() == null) {
            return CaptchaConfig.builder().autoSubmit(defaultAutoSubmit).build();
        }
        CaptchaConfig parsed = CaptchaConfig.fromMap(configModel.getConfig());
        if (!configModel.getConfig().containsKey("autoSubmit")) {
            return CaptchaConfig.builder()
                    .maxNumber(parsed.getMaxNumber())
                    .ttlSeconds(parsed.getTtlSeconds())
                    .mode(parsed.getMode())
                    .autoSubmit(defaultAutoSubmit)
                    .build();
        }
        return parsed;
    }
}
