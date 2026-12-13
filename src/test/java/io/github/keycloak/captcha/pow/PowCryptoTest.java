package io.github.keycloak.captcha.pow;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class PowCryptoTest {

    @Test
    void sha256MatchesStandardVectors() {
        // FIPS 180-4 / NIST standard vectors
        assertEquals(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                PowCrypto.sha256Hex("")
        );
        assertEquals(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                PowCrypto.sha256Hex("abc")
        );
    }

    @Test
    void hmacSha256IsDeterministicAndDetectsChanges() {
        byte[] secret = "super-secret-key".getBytes(StandardCharsets.UTF_8);
        String mac1 = PowCrypto.hmacSha256Hex(secret, "payload-1");
        String mac2 = PowCrypto.hmacSha256Hex(secret, "payload-1");
        String mac3 = PowCrypto.hmacSha256Hex(secret, "payload-2");

        assertEquals(64, mac1.length());
        assertEquals(mac1, mac2);
        assertNotEquals(mac1, mac3);
    }

    @Test
    void constantTimeEqualsHandlesNullAndMismatch() {
        assertTrue(PowCrypto.constantTimeEquals("abc", "abc"));
        assertFalse(PowCrypto.constantTimeEquals("abc", "abd"));
        assertFalse(PowCrypto.constantTimeEquals("abc", null));
        assertFalse(PowCrypto.constantTimeEquals(null, "abc"));
    }
}
