package com.csc.rssp.credentials.service;

import com.csc.rssp.common.error.CscException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Primary;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

/**
 * CR-009 — Email-based OTP delivery (default for v1).
 * Uses Spring JavaMailSender; configured for MailHog in dev.
 */
@Slf4j
@Service
@Primary
@RequiredArgsConstructor
public class EmailOtpDeliveryService implements OtpDeliveryService {

    private final JavaMailSender mailSender;

    @Override
    public void deliver(String emailAddress, String otp) {
        log.info("Sending OTP email to: {}", emailAddress);
        try {
            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom("noreply@csc-rssp.local");
            message.setTo(emailAddress);
            message.setSubject("Your CSC RSSP Authorization Code");
            message.setText(
                "Your one-time authorization code is: " + otp + "\n\n" +
                "This code is valid for 5 minutes. Do not share it with anyone."
            );
            mailSender.send(message);
            log.info("OTP email sent successfully to: {}", emailAddress);
        } catch (Exception e) {
            log.error("Failed to send OTP email to {}: {}", emailAddress, e.getMessage());
            throw CscException.serverError("OTP delivery failed");
        }
    }
}
