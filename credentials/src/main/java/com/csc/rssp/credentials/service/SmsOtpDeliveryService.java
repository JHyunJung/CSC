package com.csc.rssp.credentials.service;

import com.csc.rssp.common.error.CscException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * CR-009 — SMS OTP delivery stub (configure for v2).
 * Not primary — EmailOtpDeliveryService is used by default.
 */
@Slf4j
@Service
public class SmsOtpDeliveryService implements OtpDeliveryService {

    @Override
    public void deliver(String phoneNumber, String otp) {
        // Stub: SMS delivery not configured in v1
        log.warn("SMS OTP delivery is not configured in v1. Phone: {}, OTP suppressed for security.", phoneNumber);
        throw CscException.notSupported("SMS OTP delivery not supported in v1");
    }
}
