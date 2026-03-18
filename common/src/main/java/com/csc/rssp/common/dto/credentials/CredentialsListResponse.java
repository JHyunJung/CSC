package com.csc.rssp.common.dto.credentials;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * CSC API V2.2 — POST /csc/v2/credentials/list response.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CredentialsListResponse(
        @JsonProperty("credentialIDs")
        List<String> credentialIDs,

        @JsonProperty("credentialInfos")
        List<CredentialInfo> credentialInfos,

        @JsonProperty("nextPageToken")
        String nextPageToken
) {}
