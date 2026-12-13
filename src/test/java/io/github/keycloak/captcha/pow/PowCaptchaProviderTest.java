package io.github.keycloak.captcha.pow;

import io.github.keycloak.captcha.spi.CaptchaConfig;
import io.github.keycloak.captcha.spi.CaptchaMode;
import io.github.keycloak.captcha.spi.CaptchaVerificationResult;
import io.github.keycloak.captcha.spi.CaptchaVerificationResult.FailureReason;
import io.github.keycloak.captcha.spi.PowChallenge;
import io.github.keycloak.captcha.spi.PowSolution;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.util.JsonSerialization;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class PowCaptchaProviderTest {

    private static final byte[] SECRET = "test-hmac-secret-32-bytes-long!!".getBytes(StandardCharsets.UTF_8);
    private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");

    private KeycloakSession session;
    private Map<String, Map<String, String>> singleUseStore;
    private SingleUseObjectProvider singleUseObjects;
    private Clock fixedClock;
    private PowCaptchaProvider provider;

    @BeforeEach
    void setUp() {
        session = mock(KeycloakSession.class);
        singleUseStore = new HashMap<>();
        singleUseObjects = mock(SingleUseObjectProvider.class);

        doAnswer(inv -> {
            String key = inv.getArgument(0);
            Map<String, String> notes = inv.getArgument(2);
            singleUseStore.put(key, notes);
            return null;
        }).when(singleUseObjects).put(anyString(), anyLong(), anyMap());

        when(singleUseObjects.get(anyString())).thenAnswer(inv -> {
            String key = inv.getArgument(0);
            return singleUseStore.remove(key);
        });

        when(session.singleUseObjects()).thenReturn(singleUseObjects);
        fixedClock = Clock.fixed(NOW, ZoneOffset.UTC);
        provider = new PowCaptchaProvider(session, SECRET, CaptchaConfig.defaults(), fixedClock);
    }

    @Test
    void createAndVerifyValidSolutionSucceeds() throws Exception {
        CaptchaConfig config = CaptchaConfig.builder().maxNumber(2_000).ttlSeconds(120).build();
        PowChallenge challenge = provider.createChallenge(config);

        int solvedNumber = solveLocally(challenge);
        String payload = buildSolutionJson(challenge, solvedNumber, 42L);

        CaptchaVerificationResult result = provider.verify(payload);
        assertTrue(result.isValid());
        assertEquals(FailureReason.NONE, result.getFailureReason());
        assertEquals(42L, result.getClientSolveTimeMs());
    }

    @Test
    void replayAttackIsRejected() throws Exception {
        CaptchaConfig config = CaptchaConfig.builder().maxNumber(1_000).ttlSeconds(120).build();
        PowChallenge challenge = provider.createChallenge(config);
        int solvedNumber = solveLocally(challenge);
        String payload = buildSolutionJson(challenge, solvedNumber, 15L);

        assertTrue(provider.verify(payload).isValid());

        CaptchaVerificationResult replay = provider.verify(payload);
        assertFalse(replay.isValid());
        assertEquals(FailureReason.ALREADY_USED, replay.getFailureReason());
    }

    @Test
    void expiredChallengeIsRejected() throws Exception {
        CaptchaConfig config = CaptchaConfig.builder().maxNumber(1_000).ttlSeconds(60).build();
        PowChallenge challenge = provider.createChallenge(config);
        int solvedNumber = solveLocally(challenge);
        String payload = buildSolutionJson(challenge, solvedNumber, 10L);

        Clock futureClock = Clock.fixed(NOW.plusSeconds(61), ZoneOffset.UTC);
        PowCaptchaProvider laterProvider = new PowCaptchaProvider(session, SECRET, config, futureClock);

        CaptchaVerificationResult result = laterProvider.verify(payload);
        assertFalse(result.isValid());
        assertEquals(FailureReason.EXPIRED, result.getFailureReason());
    }

    @Test
    void tamperedSignatureIsRejected() throws Exception {
        CaptchaConfig config = CaptchaConfig.builder().maxNumber(1_000).build();
        PowChallenge challenge = provider.createChallenge(config);
        int solvedNumber = solveLocally(challenge);

        PowSolution sol = toSolution(challenge, solvedNumber, 10L);
        sol.setSignature("0000" + challenge.getSignature().substring(4));

        CaptchaVerificationResult result = provider.verify(JsonSerialization.writeValueAsString(sol));
        assertFalse(result.isValid());
        assertEquals(FailureReason.INVALID_SIGNATURE, result.getFailureReason());
    }

    @Test
    void wrongNumberIsRejected() throws Exception {
        CaptchaConfig config = CaptchaConfig.builder().maxNumber(1_000).build();
        PowChallenge challenge = provider.createChallenge(config);
        int solvedNumber = solveLocally(challenge);
        int wrongNumber = (solvedNumber == 0) ? 1 : 0;

        String payload = buildSolutionJson(challenge, wrongNumber, 10L);
        CaptchaVerificationResult result = provider.verify(payload);
        assertFalse(result.isValid());
        assertEquals(FailureReason.HASH_MISMATCH, result.getFailureReason());
    }

    @Test
    void outOfRangeNumberIsRejected() throws Exception {
        CaptchaConfig config = CaptchaConfig.builder().maxNumber(1_000).build();
        PowChallenge challenge = provider.createChallenge(config);

        String payload = buildSolutionJson(challenge, 1_001, 10L);
        CaptchaVerificationResult result = provider.verify(payload);
        assertFalse(result.isValid());
        assertEquals(FailureReason.OUT_OF_RANGE, result.getFailureReason());
    }

    @Test
    void missingAndMalformedPayloadsAreRejected() {
        assertEquals(FailureReason.MISSING_PAYLOAD, provider.verify(null).getFailureReason());
        assertEquals(FailureReason.MISSING_PAYLOAD, provider.verify("   ").getFailureReason());
        assertEquals(FailureReason.INVALID_FORMAT, provider.verify("{not-json").getFailureReason());
    }

    @Test
    void verifyFromFormExtractsField() throws Exception {
        CaptchaConfig config = CaptchaConfig.builder().maxNumber(1_000).build();
        PowChallenge challenge = provider.createChallenge(config);
        int solvedNumber = solveLocally(challenge);

        MultivaluedMap<String, String> formData = new MultivaluedHashMap<>();
        formData.add(CaptchaConfig.FORM_FIELD_NAME, buildSolutionJson(challenge, solvedNumber, 20L));

        assertTrue(provider.verifyFromForm(formData, config).isValid());
    }

    @Test
    void prepareFormAndChallengeResponsePopulateTemplateAttributes() {
        AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
        LoginFormsProvider form = mock(LoginFormsProvider.class);
        Response expectedResponse = mock(Response.class);

        when(context.form()).thenReturn(form);
        when(form.setAttribute(anyString(), any())).thenReturn(form);
        when(form.setError(anyString())).thenReturn(form);
        when(form.createForm("pow-captcha.ftl")).thenReturn(expectedResponse);

        CaptchaConfig config = CaptchaConfig.builder()
                .maxNumber(1_000)
                .mode(CaptchaMode.CHECKBOX)
                .autoSubmit(false)
                .build();

        Response actual = provider.challengeResponse(context, config, "powCaptchaInvalidError");
        assertSame(expectedResponse, actual);
        verify(form).setAttribute(eq("powCaptchaChallengeJson"), anyString());
        verify(form).setAttribute("powCaptchaMode", "CHECKBOX");
        verify(form).setAttribute("powCaptchaAutoSubmit", false);
        verify(form).setAttribute("powCaptchaFieldName", CaptchaConfig.FORM_FIELD_NAME);
        verify(form).setError("powCaptchaInvalidError");
        verify(form).createForm("pow-captcha.ftl");
    }

    private static int solveLocally(PowChallenge challenge) {
        for (int n = 0; n <= challenge.getMaxNumber(); n++) {
            if (PowCrypto.sha256Hex(challenge.getSalt() + n).equals(challenge.getChallenge())) {
                return n;
            }
        }
        fail("Could not solve generated challenge within maxNumber");
        return -1;
    }

    private static PowSolution toSolution(PowChallenge c, int number, long tookMs) {
        PowSolution sol = new PowSolution();
        sol.setAlgorithm(c.getAlgorithm());
        sol.setChallenge(c.getChallenge());
        sol.setSalt(c.getSalt());
        sol.setNumber(number);
        sol.setMaxNumber(c.getMaxNumber());
        sol.setExpiresAt(c.getExpiresAt());
        sol.setSignature(c.getSignature());
        sol.setTookMs(tookMs);
        return sol;
    }

    private static String buildSolutionJson(PowChallenge c, int number, long tookMs) throws Exception {
        return JsonSerialization.writeValueAsString(toSolution(c, number, tookMs));
    }
}
