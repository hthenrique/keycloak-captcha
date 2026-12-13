package io.github.keycloak.captcha.spi;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.provider.Provider;

/**
 * Native Keycloak CAPTCHA SPI provider.
 * <p>
 * Any Keycloak SPI (Authenticator, RequiredAction, FormAction, RealmResourceProvider, etc.)
 * can obtain an instance via {@code session.getProvider(CaptchaProvider.class)}.
 */
public interface CaptchaProvider extends Provider {

    /**
     * Template name for the standalone PoW CAPTCHA challenge screen.
     */
    String STANDALONE_TEMPLATE = "pow-captcha.ftl";

    /**
     * Generates a new signed Proof-of-Work challenge using default configuration.
     */
    default PowChallenge createChallenge() {
        return createChallenge(CaptchaConfig.defaults());
    }

    /**
     * Generates a new signed Proof-of-Work challenge with the given configuration.
     */
    PowChallenge createChallenge(CaptchaConfig config);

    /**
     * Verifies a JSON-encoded {@link PowSolution} payload.
     * Performs signature validation, expiration check, single-use replay protection,
     * and SHA-256 Proof-of-Work verification.
     */
    CaptchaVerificationResult verify(String payloadJson);

    /**
     * Convenience method to extract the CAPTCHA payload from a JAX-RS form submission
     * using {@link CaptchaConfig#FORM_FIELD_NAME} and verify it.
     */
    default CaptchaVerificationResult verifyFromForm(MultivaluedMap<String, String> formData) {
        return verifyFromForm(formData, CaptchaConfig.defaults());
    }

    /**
     * Convenience method to extract the CAPTCHA payload from a JAX-RS form submission
     * using {@code config.getFormFieldName()} and verify it.
     */
    default CaptchaVerificationResult verifyFromForm(MultivaluedMap<String, String> formData, CaptchaConfig config) {
        if (formData == null) {
            return CaptchaVerificationResult.failure(
                    CaptchaVerificationResult.FailureReason.MISSING_PAYLOAD,
                    "Form data is missing"
            );
        }
        String fieldName = config != null ? config.getFormFieldName() : CaptchaConfig.FORM_FIELD_NAME;
        return verify(formData.getFirst(fieldName));
    }

    /**
     * Attaches a fresh PoW challenge and widget configuration attributes to a {@link LoginFormsProvider},
     * allowing any custom FTL template to embed {@code pow-captcha-widget.ftl}.
     */
    PowChallenge prepareForm(LoginFormsProvider form, CaptchaConfig config);

    /**
     * Renders the standalone {@code pow-captcha.ftl} challenge screen for any {@code Authenticator}.
     */
    default Response challengeResponse(AuthenticationFlowContext context, CaptchaConfig config) {
        return challengeResponse(context, config, null);
    }

    /**
     * Renders the standalone {@code pow-captcha.ftl} challenge screen for any {@code Authenticator},
     * optionally displaying a localized error message key or text.
     */
    Response challengeResponse(AuthenticationFlowContext context, CaptchaConfig config, String errorMessage);
}
