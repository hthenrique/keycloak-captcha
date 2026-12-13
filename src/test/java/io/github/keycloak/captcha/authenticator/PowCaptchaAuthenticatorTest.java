package io.github.keycloak.captcha.authenticator;

import io.github.keycloak.captcha.spi.CaptchaConfig;
import io.github.keycloak.captcha.spi.CaptchaProvider;
import io.github.keycloak.captcha.spi.CaptchaVerificationResult;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.KeycloakSession;

import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class PowCaptchaAuthenticatorTest {

    private PowCaptchaAuthenticator authenticator;
    private AuthenticationFlowContext context;
    private CaptchaProvider captchaProvider;
    private HttpRequest httpRequest;
    private EventBuilder eventBuilder;

    @BeforeEach
    void setUp() {
        authenticator = new PowCaptchaAuthenticator();
        context = mock(AuthenticationFlowContext.class);
        KeycloakSession session = mock(KeycloakSession.class);
        captchaProvider = mock(CaptchaProvider.class);
        httpRequest = mock(HttpRequest.class);
        eventBuilder = mock(EventBuilder.class);

        when(context.getSession()).thenReturn(session);
        when(session.getProvider(CaptchaProvider.class)).thenReturn(captchaProvider);
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(context.getEvent()).thenReturn(eventBuilder);
    }

    @Test
    void authenticateRendersChallengeScreen() {
        Response challengeResponse = mock(Response.class);
        when(captchaProvider.challengeResponse(eq(context), any(CaptchaConfig.class)))
                .thenReturn(challengeResponse);

        authenticator.authenticate(context);

        verify(context).challenge(challengeResponse);
    }

    @Test
    void actionSucceedsWhenCaptchaValid() {
        MultivaluedMap<String, String> formData = new MultivaluedHashMap<>();
        when(httpRequest.getDecodedFormParameters()).thenReturn(formData);
        when(captchaProvider.verifyFromForm(eq(formData), any(CaptchaConfig.class)))
                .thenReturn(CaptchaVerificationResult.success(35L));

        authenticator.action(context);

        verify(context).success();
        verify(context, never()).failureChallenge(any(), any());
    }

    @Test
    void actionFailsAndRechallengesWhenCaptchaInvalid() {
        MultivaluedMap<String, String> formData = new MultivaluedHashMap<>();
        Response errorResponse = mock(Response.class);

        when(httpRequest.getDecodedFormParameters()).thenReturn(formData);
        when(captchaProvider.verifyFromForm(eq(formData), any(CaptchaConfig.class)))
                .thenReturn(CaptchaVerificationResult.failure(
                        CaptchaVerificationResult.FailureReason.MISSING_PAYLOAD,
                        "missing"
                ));
        when(captchaProvider.challengeResponse(eq(context), any(CaptchaConfig.class), eq(PowCaptchaAuthenticator.ERROR_MESSAGE_KEY)))
                .thenReturn(errorResponse);

        authenticator.action(context);

        verify(eventBuilder).error(Errors.INVALID_REQUEST);
        verify(context).failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, errorResponse);
        verify(context, never()).success();
    }
}
