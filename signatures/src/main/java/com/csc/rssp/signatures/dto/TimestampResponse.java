package com.csc.rssp.signatures.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * SG-008 — Response for POST /csc/v2/signatures/timestamp.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record TimestampResponse(
        @JsonProperty("timestamp")
        String timestamp
) {}
