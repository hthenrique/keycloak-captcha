package io.github.keycloak.captcha.authenticator;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

/**
 * Factory for {@link PowCaptchaAuthenticator}.
 */
public class PowCaptchaAuthenticatorFactory implements AuthenticatorFactory {

    public static final String PROVIDER_ID = "pow-captcha-authenticator";
    private static final PowCaptchaAuthenticator SINGLETON = new PowCaptchaAuthenticator();
    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES =
            PowCaptchaConfigProperties.buildProperties(true);

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "Proof-of-Work CAPTCHA (SHA-256)";
    }

    @Override
    public String getReferenceCategory() {
        return "captcha";
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return new AuthenticationExecutionModel.Requirement[]{
                AuthenticationExecutionModel.Requirement.REQUIRED,
                AuthenticationExecutionModel.Requirement.ALTERNATIVE,
                AuthenticationExecutionModel.Requirement.DISABLED
        };
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public String getHelpText() {
        return "Native zero-API Proof-of-Work (SHA-256) CAPTCHA solved by the user's browser in the background.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG_PROPERTIES;
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return SINGLETON;
    }

    @Override
    public void init(Config.Scope config) {
        // No init required
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // No post-init required
    }

    @Override
    public void close() {
        // Nothing to close
    }
}
