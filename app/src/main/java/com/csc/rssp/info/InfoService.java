package com.csc.rssp.info;

import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.dto.info.InfoRequest;
import com.csc.rssp.common.dto.info.InfoResponse;
import com.csc.rssp.config.CscOAuth2Properties;
import com.csc.rssp.config.CscRsspProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * BE-008 — Service that constructs the info API response.
 * Returns the RSSP's capabilities per CSC API V2.2 spec.
 */
@Slf4j
@Service
public class InfoService {

    private final CscRsspProperties rsspProperties;
    private final CscOAuth2Properties oauth2Properties;

    public InfoService(CscRsspProperties rsspProperties, CscOAuth2Properties oauth2Properties) {
        this.rsspProperties = rsspProperties;
        this.oauth2Properties = oauth2Properties;
    }

    /**
     * Build and return the info response.
     * The response is mostly static config-driven data describing this RSSP's capabilities.
     *
     * @param request optional request with preferred lang; if present, used as the response lang
     * @return InfoResponse conforming to CSC V2.2 spec
     */
    public InfoResponse getInfo(InfoRequest request) {
        log.info("Info endpoint called (lang={})", request != null ? request.lang() : null);
        String issuer = oauth2Properties.issuer();

        // If the request supplies a preferred lang, honour it; otherwise use the configured default.
        String responseLang = (request != null && request.lang() != null && !request.lang().isBlank())
                ? request.lang()
                : rsspProperties.lang();

        return new InfoResponse(
                CscConstants.SPEC_VERSION,
                rsspProperties.name(),
                rsspProperties.logo(),
                rsspProperties.region(),
                responseLang,
                rsspProperties.description(),
                List.of(CscConstants.AUTH_TYPE_OAUTH2_CODE, CscConstants.AUTH_TYPE_BASIC),
                null,   // oauth2 String field — null per PM decision; use oauth2Issuer only
                issuer,
                CscConstants.SUPPORTED_METHODS,
                new InfoResponse.SignAlgorithms(
                        CscConstants.SUPPORTED_ALGOS,
                        CscConstants.SUPPORTED_ALGO_PARAMS
                ),
                new InfoResponse.SignatureFormatsInfo(
                        CscConstants.SIGNATURE_FORMATS,
                        CscConstants.ENVELOPE_PROPERTIES,
                        true
                ),
                CscConstants.CONFORMANCE_LEVELS,
                CscConstants.DOCUMENT_TYPES,
                CscConstants.SUPPORTED_HASH_TYPES,
                false,  // asynchronousOperationMode not supported in v1
                false   // validationInfo not supported in v1
        );
    }
}
