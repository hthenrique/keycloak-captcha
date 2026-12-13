package io.github.keycloak.captcha.spi;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import org.keycloak.util.JsonSerialization;

import java.io.IOException;

/**
 * Represents the Proof-of-Work solution submitted by the client browser.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public class PowSolution {

    @JsonProperty("algorithm")
    private String algorithm;

    @JsonProperty("challenge")
    private String challenge;

    @JsonProperty("salt")
    private String salt;

    @JsonProperty("number")
    private Integer number;

    @JsonProperty("maxNumber")
    private Integer maxNumber;

    @JsonProperty("expiresAt")
    private Long expiresAt;

    @JsonProperty("signature")
    private String signature;

    @JsonProperty("tookMs")
    private Long tookMs;

    public PowSolution() {
    }

    public static PowSolution fromJson(String json) throws IOException {
        return JsonSerialization.readValue(json, PowSolution.class);
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public void setAlgorithm(String algorithm) {
        this.algorithm = algorithm;
    }

    public String getChallenge() {
        return challenge;
    }

    public void setChallenge(String challenge) {
        this.challenge = challenge;
    }

    public String getSalt() {
        return salt;
    }

    public void setSalt(String salt) {
        this.salt = salt;
    }

    public Integer getNumber() {
        return number;
    }

    public void setNumber(Integer number) {
        this.number = number;
    }

    public Integer getMaxNumber() {
        return maxNumber;
    }

    public void setMaxNumber(Integer maxNumber) {
        this.maxNumber = maxNumber;
    }

    public Long getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(Long expiresAt) {
        this.expiresAt = expiresAt;
    }

    public String getSignature() {
        return signature;
    }

    public void setSignature(String signature) {
        this.signature = signature;
    }

    public Long getTookMs() {
        return tookMs;
    }

    public void setTookMs(Long tookMs) {
        this.tookMs = tookMs;
    }
}
