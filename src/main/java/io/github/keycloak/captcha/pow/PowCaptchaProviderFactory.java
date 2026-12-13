package io.github.keycloak.captcha.pow;

import io.github.keycloak.captcha.spi.CaptchaConfig;
import io.github.keycloak.captcha.spi.CaptchaMode;
import io.github.keycloak.captcha.spi.CaptchaProvider;
import io.github.keycloak.captcha.spi.CaptchaProviderFactory;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

import java.nio.charset.StandardCharsets;

/**
 * Factory for {@link PowCaptchaProvider}.
 * <p>
 * Supports optional global configuration via Keycloak SPI properties:
 * <ul>
 *   <li>{@code --spi-pow-captcha-default-hmac-secret=...} (recommended in multi-node clusters)</li>
 *   <li>{@code --spi-pow-captcha-default-max-number=50000}</li>
 *   <li>{@code --spi-pow-captcha-default-ttl-seconds=300}</li>
 *   <li>{@code --spi-pow-captcha-default-mode=AUTO}</li>
 * </ul>
 */
public class PowCaptchaProviderFactory implements CaptchaProviderFactory {

    public static final String PROVIDER_ID = "default";
    private static final Logger LOG = Logger.getLogger(PowCaptchaProviderFactory.class);

    private byte[] hmacSecret;
    private CaptchaConfig defaultConfig;

    @Override
    public CaptchaProvider create(KeycloakSession session) {
        return new PowCaptchaProvider(session, hmacSecret, defaultConfig);
    }

    @Override
    public void init(Config.Scope config) {
        String configuredSecret = config != null ? config.get("hmacSecret") : null;
        if (configuredSecret != null && !configuredSecret.isBlank()) {
            this.hmacSecret = configuredSecret.getBytes(StandardCharsets.UTF_8);
            LOG.info("Initialized PowCaptchaProviderFactory with configured HMAC secret");
        } else {
            this.hmacSecret = PowCrypto.randomSecretBytes(32);
            LOG.info("Initialized PowCaptchaProviderFactory with ephemeral 256-bit HMAC secret "
                    + "(configure spi-pow-captcha-default-hmac-secret for multi-node clusters)");
        }

        int maxNumber = config != null
                ? config.getInt("maxNumber", CaptchaConfig.DEFAULT_MAX_NUMBER)
                : CaptchaConfig.DEFAULT_MAX_NUMBER;
        int ttlSeconds = config != null
                ? config.getInt("ttlSeconds", CaptchaConfig.DEFAULT_TTL_SECONDS)
                : CaptchaConfig.DEFAULT_TTL_SECONDS;
        CaptchaMode mode = config != null
                ? CaptchaMode.fromString(config.get("mode"), CaptchaMode.AUTO)
                : CaptchaMode.AUTO;

        this.defaultConfig = CaptchaConfig.builder()
                .maxNumber(maxNumber)
                .ttlSeconds(ttlSeconds)
                .mode(mode)
                .autoSubmit(true)
                .build();
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // No post-init required
    }

    @Override
    public void close() {
        // Nothing to close
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
