package io.github.keycloak.captcha.authenticator;

import org.keycloak.Config;
import org.keycloak.authentication.FormAction;
import org.keycloak.authentication.FormActionFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

/**
 * Factory for {@link PowCaptchaFormAction}.
 */
public class PowCaptchaFormActionFactory implements FormActionFactory {

    public static final String PROVIDER_ID = "pow-captcha-form-action";
    private static final PowCaptchaFormAction SINGLETON = new PowCaptchaFormAction();
    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES =
            PowCaptchaConfigProperties.buildProperties(false);

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "Proof-of-Work CAPTCHA (Form Action)";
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
                AuthenticationExecutionModel.Requirement.DISABLED
        };
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public String getHelpText() {
        return "Embeds and validates a Proof-of-Work (SHA-256) CAPTCHA in form-based flows (e.g., Registration).";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG_PROPERTIES;
    }

    @Override
    public FormAction create(KeycloakSession session) {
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
