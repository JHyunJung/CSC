package com.csc.rssp.signatures.controller;

import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.signatures.dto.TimestampRequest;
import com.csc.rssp.signatures.dto.TimestampResponse;
import com.csc.rssp.signatures.timestamp.TimestampService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/**
 * SG-008 — POST /csc/v2/signatures/timestamp
 * Issues an RFC 3161 timestamp token for the provided hash.
 * Requires Bearer JWT with 'service' scope.
 */
@Slf4j
@RestController
@RequestMapping(CscConstants.BASE_PATH + "/signatures")
@RequiredArgsConstructor
public class TimestampController {

    private final TimestampService timestampService;

    @PostMapping("/timestamp")
    public ResponseEntity<TimestampResponse> timestamp(
            @Valid @RequestBody TimestampRequest request) {
        log.debug("POST /signatures/timestamp hashAlgo={}", request.hashAlgo());
        TimestampResponse response = timestampService.timestamp(request);
        return ResponseEntity.ok(response);
    }
}
