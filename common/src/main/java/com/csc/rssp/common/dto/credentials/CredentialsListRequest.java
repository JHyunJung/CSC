package com.csc.rssp.common.dto.credentials;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * CSC API V2.2 — POST /csc/v2/credentials/list request body.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CredentialsListRequest(
        @JsonProperty("userID")
        String userID,

        @JsonProperty("credentialInfo")
        Boolean credentialInfo,

        @JsonProperty("certificates")
        String certificates,

        @JsonProperty("certInfo")
        Boolean certInfo,

        @JsonProperty("authInfo")
        Boolean authInfo,

        @JsonProperty("onlyValid")
        Boolean onlyValid,

        @JsonProperty("lang")
        String lang,

        @JsonProperty("clientData")
        String clientData,

        @JsonProperty("pageToken")
        String pageToken,

        @JsonProperty("maxResults")
        Integer maxResults
) {}
