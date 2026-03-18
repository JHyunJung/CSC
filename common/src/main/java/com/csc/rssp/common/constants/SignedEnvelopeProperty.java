package com.csc.rssp.common.constants;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * CSC API V2.2 signedEnvelopeProperty values.
 * Controls how the signature relates to the signed document.
 */
public enum SignedEnvelopeProperty {

    DETACHED("detached"),
    ATTACHED("attached"),
    ENVELOPED("enveloped"),
    ENVELOPING("enveloping");

    private final String value;

    SignedEnvelopeProperty(String value) {
        this.value = value;
    }

    @JsonValue
    public String getValue() {
        return value;
    }

    @JsonCreator
    public static SignedEnvelopeProperty fromValue(String value) {
        if (value == null) {
            return null;
        }
        for (SignedEnvelopeProperty prop : values()) {
            if (prop.value.equalsIgnoreCase(value)) {
                return prop;
            }
        }
        throw new IllegalArgumentException("Unknown signedEnvelopeProperty: " + value);
    }
}
