package io.github.keycloak.captcha.spi;

import com.fasterxml.jackson.annotation.JsonProperty;
import org.keycloak.util.JsonSerialization;

import java.io.IOException;

/**
 * Represents a signed Proof-of-Work challenge sent to the client browser.
 * The client must find {@code number} in {@code [0, maxNumber]} such that
 * {@code SHA-256(salt + number) == challenge}.
 */
public class PowChallenge {

    @JsonProperty("algorithm")
    private String algorithm;

    @JsonProperty("challenge")
    private String challenge;

    @JsonProperty("salt")
    private String salt;

    @JsonProperty("maxNumber")
    private int maxNumber;

    @JsonProperty("expiresAt")
    private long expiresAt;

    @JsonProperty("signature")
    private String signature;

    public PowChallenge() {
    }

    public PowChallenge(String algorithm, String challenge, String salt, int maxNumber, long expiresAt, String signature) {
        this.algorithm = algorithm;
        this.challenge = challenge;
        this.salt = salt;
        this.maxNumber = maxNumber;
        this.expiresAt = expiresAt;
        this.signature = signature;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public String getChallenge() {
        return challenge;
    }

    public String getSalt() {
        return salt;
    }

    public int getMaxNumber() {
        return maxNumber;
    }

    public long getExpiresAt() {
        return expiresAt;
    }

    public String getSignature() {
        return signature;
    }

    public String toJson() {
        try {
            return JsonSerialization.writeValueAsString(this);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to serialize PowChallenge to JSON", e);
        }
    }
}
