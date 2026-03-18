package com.csc.rssp.common.dto.info;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * CSC API V2.2 — POST /csc/v2/info request body.
 * All fields are optional per spec. lang is the preferred language for responses.
 */
public record InfoRequest(
        @JsonProperty("lang")
        String lang
) {
    public InfoRequest() {
        this(null);
    }
}
