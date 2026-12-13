package io.github.keycloak.captcha.authenticator;

import io.github.keycloak.captcha.spi.CaptchaConfig;
import io.github.keycloak.captcha.spi.CaptchaProvider;
import io.github.keycloak.captcha.spi.CaptchaVerificationResult;
import jakarta.ws.rs.core.MultivaluedMap;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.events.Errors;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/**
 * Ready-to-use Keycloak {@link Authenticator} that enforces a native Proof-of-Work CAPTCHA
 * using {@link CaptchaProvider}. Can be added to any authentication flow (Browser, Reset Credentials, etc.).
 */
public class PowCaptchaAuthenticator implements Authenticator {

    private static final Logger LOG = Logger.getLogger(PowCaptchaAuthenticator.class);
    static final String ERROR_MESSAGE_KEY = "powCaptchaInvalidError";

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        CaptchaProvider captcha = getCaptchaProvider(context.getSession());
        CaptchaConfig config = PowCaptchaConfigProperties.resolveConfig(context.getAuthenticatorConfig(), true);
        context.challenge(captcha.challengeResponse(context, config));
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        CaptchaProvider captcha = getCaptchaProvider(context.getSession());
        CaptchaConfig config = PowCaptchaConfigProperties.resolveConfig(context.getAuthenticatorConfig(), true);
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();

        CaptchaVerificationResult result = captcha.verifyFromForm(formData, config);
        if (result.isValid()) {
            context.success();
            return;
        }

        LOG.debugf("PoW CAPTCHA verification failed: %s (%s)", result.getFailureReason(), result.getMessage());
        context.getEvent().error(Errors.INVALID_REQUEST);
        context.failureChallenge(
                AuthenticationFlowError.INVALID_CREDENTIALS,
                captcha.challengeResponse(context, config, ERROR_MESSAGE_KEY)
        );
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
