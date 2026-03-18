package com.csc.rssp.credentials.controller;

import com.csc.rssp.common.dto.credentials.SendOtpRequest;
import com.csc.rssp.credentials.service.OtpService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * CR-009 — POST /csc/v2/credentials/sendOTP
 * Generates and delivers a 6-digit OTP to the user's registered email.
 */
@Slf4j
@RestController
@RequestMapping("/csc/v2/credentials")
@RequiredArgsConstructor
public class SendOtpController {

    private final OtpService otpService;

    @PostMapping("/sendOTP")
    public ResponseEntity<Void> sendOtp(
            @Valid @RequestBody SendOtpRequest request,
            Authentication authentication) {

        String userId = authentication.getName();
        log.debug("POST /credentials/sendOTP credentialID={}, user={}", request.credentialID(), userId);
        otpService.sendOtp(userId, request.credentialID());
        // CRED-H11: Return HTTP 204 No Content per CSC V2.2 spec
        return ResponseEntity.noContent().build();
    }
}
