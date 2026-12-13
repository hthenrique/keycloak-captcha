package io.github.keycloak.captcha.spi;

import org.keycloak.provider.Provider;
import org.keycloak.provider.ProviderFactory;
import org.keycloak.provider.Spi;

/**
 * Registers the native Proof-of-Work CAPTCHA SPI in Keycloak so any component
 * can call {@code session.getProvider(CaptchaProvider.class)}.
 */
public class CaptchaSpi implements Spi {

    public static final String SPI_NAME = "pow-captcha";

    @Override
    public boolean isInternal() {
        return false;
    }

    @Override
    public String getName() {
        return SPI_NAME;
    }

    @Override
    public Class<? extends Provider> getProviderClass() {
        return CaptchaProvider.class;
    }

    @Override
    @SuppressWarnings("rawtypes")
    public Class<? extends ProviderFactory> getProviderFactoryClass() {
        return CaptchaProviderFactory.class;
    }
}
