package com.csc.rssp.common.dto.signatures;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * CSC API V2.2 — POST /csc/v2/signatures/signHash response.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record SignHashResponse(
        @JsonProperty("signatures")
        List<String> signatures,

        @JsonProperty("responseID")
        String responseID
) {}
