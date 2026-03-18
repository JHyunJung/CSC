package com.csc.rssp.controller;

import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.dto.info.InfoRequest;
import com.csc.rssp.common.dto.info.InfoResponse;
import com.csc.rssp.info.InfoService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * BE-008 — POST /csc/v2/info endpoint.
 * Returns RSSP capabilities per CSC API V2.2 spec section 11.1.
 * This endpoint is publicly accessible (no auth required).
 */
@Slf4j
@RestController
@RequestMapping(CscConstants.BASE_PATH)
@Tag(name = "Service", description = "CSC API V2.2 service-level endpoints")
public class InfoController {

    private final InfoService infoService;

    public InfoController(InfoService infoService) {
        this.infoService = infoService;
    }

    /**
     * POST /csc/v2/info
     * Returns RSSP capabilities. Request body is optional.
     * Per CSC spec: no authentication required for info endpoint.
     */
    @PostMapping(
            value = "/info",
            consumes = {MediaType.APPLICATION_JSON_VALUE, MediaType.ALL_VALUE},
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    @Operation(
            summary = "Get RSSP information",
            description = "Returns the capabilities and configuration of this Remote Signing Service Provider (RSSP). " +
                    "Per CSC API V2.2 spec section 11.1. No authentication required."
    )
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "RSSP information returned successfully",
                    content = @Content(schema = @Schema(implementation = InfoResponse.class))),
            @ApiResponse(responseCode = "500", description = "Internal server error")
    })
    public ResponseEntity<InfoResponse> info(
            @RequestBody(required = false) InfoRequest request
    ) {
        InfoRequest req = request != null ? request : new InfoRequest();
        log.debug("POST /info lang={}", req.lang());
        return ResponseEntity.ok(infoService.getInfo(req));
    }
}
