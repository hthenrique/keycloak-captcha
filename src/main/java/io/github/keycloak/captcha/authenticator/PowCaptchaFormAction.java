package io.github.keycloak.captcha.authenticator;

import io.github.keycloak.captcha.spi.CaptchaConfig;
import io.github.keycloak.captcha.spi.CaptchaProvider;
import io.github.keycloak.captcha.spi.CaptchaVerificationResult;
import jakarta.ws.rs.core.MultivaluedMap;
import org.jboss.logging.Logger;
import org.keycloak.authentication.FormAction;
import org.keycloak.authentication.FormContext;
import org.keycloak.authentication.ValidationContext;
import org.keycloak.events.Errors;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;

import java.util.List;

/**
 * {@link FormAction} that attaches and validates a Proof-of-Work CAPTCHA inside
 * form-based flows such as Registration.
 */
public class PowCaptchaFormAction implements FormAction {

    private static final Logger LOG = Logger.getLogger(PowCaptchaFormAction.class);
    static final String ERROR_MESSAGE_KEY = "powCaptchaInvalidError";

    @Override
    public void buildPage(FormContext context, LoginFormsProvider form) {
        CaptchaProvider captcha = getCaptchaProvider(context.getSession());
        CaptchaConfig config = PowCaptchaConfigProperties.resolveConfig(context.getAuthenticatorConfig(), false);
        captcha.prepareForm(form, config);
        form.setAttribute("powCaptchaEnabled", true);
    }

    @Override
    public void validate(ValidationContext context) {
        CaptchaProvider captcha = getCaptchaProvider(context.getSession());
        CaptchaConfig config = PowCaptchaConfigProperties.resolveConfig(context.getAuthenticatorConfig(), false);
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();

        CaptchaVerificationResult result = captcha.verifyFromForm(formData, config);
        if (result.isValid()) {
            context.success();
            return;
        }

        LOG.debugf("PoW CAPTCHA FormAction validation failed: %s (%s)", result.getFailureReason(), result.getMessage());
        context.error(Errors.INVALID_REGISTRATION);
        context.validationError(
                formData,
                List.of(new FormMessage(config.getFormFieldName(), ERROR_MESSAGE_KEY))
        );
    }

    @Override
    public void success(FormContext context) {
        // Nothing to persist on user
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // No required actions needed
    }

    @Override
    public void close() {
        // Nothing to close
    }

    private CaptchaProvider getCaptchaProvider(KeycloakSession session) {
        CaptchaProvider provider = session.getProvider(CaptchaProvider.class);
        if (provider == null) {
            throw new IllegalStateException("CaptchaProvider SPI is not registered in Keycloak");
        }
        return provider;
    }
}
