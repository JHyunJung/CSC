package com.csc.rssp.credentials.service;

/**
 * CR-009 — Pluggable OTP delivery interface.
 * Implementations: EmailOtpDeliveryService (default), SmsOtpDeliveryService (stub).
 */
public interface OtpDeliveryService {

    /**
     * Deliver a one-time password to the specified target.
     *
     * @param target the delivery target (email address or phone number)
     * @param otp    the plaintext OTP to deliver
     */
    void deliver(String target, String otp);
}
