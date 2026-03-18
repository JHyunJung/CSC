package com.csc.rssp.cert;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * Externalized configuration for certificate DN fields.
 * Bound from csc.certificate.* in application.yml.
 */
@Component
@ConfigurationProperties(prefix = "csc.certificate")
public class CertificateProperties {

    private String organizationName = "CSC RSSP";
    private String countryCode = "KR";
    private String caCommonName = "CSC RSSP Root CA";

    public String getOrganizationName() {
        return organizationName;
    }

    public void setOrganizationName(String organizationName) {
        this.organizationName = organizationName;
    }

    public String getCountryCode() {
        return countryCode;
    }

    public void setCountryCode(String countryCode) {
        this.countryCode = countryCode;
    }

    public String getCaCommonName() {
        return caCommonName;
    }

    public void setCaCommonName(String caCommonName) {
        this.caCommonName = caCommonName;
    }

    /**
     * Build a subject DN string for end-entity certificates.
     * Format: CN={userId},O={organizationName},C={countryCode}
     */
    public String buildSubjectDn(String userId) {
        return "CN=" + userId + ",O=" + organizationName + ",C=" + countryCode;
    }

    /**
     * Build the CA subject DN string.
     * Format: CN={caCommonName},O={organizationName},C={countryCode}
     */
    public String buildCaSubjectDn() {
        return "CN=" + caCommonName + ",O=" + organizationName + ",C=" + countryCode;
    }
}
