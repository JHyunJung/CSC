package com.csc.rssp.signatures.ades;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;

/**
 * SG-100 — OID registry for AdES implementations.
 * All OID values are per ETSI TS 119 312 and IETF RFC series.
 */
public final class OidRegistry {

    private OidRegistry() {}

    // ---- CMS / PKCS#9 signed attributes ----
    public static final ASN1ObjectIdentifier id_contentType =
            PKCSObjectIdentifiers.pkcs_9_at_contentType;          // 1.2.840.113549.1.9.3

    public static final ASN1ObjectIdentifier id_messageDigest =
            PKCSObjectIdentifiers.pkcs_9_at_messageDigest;         // 1.2.840.113549.1.9.4

    public static final ASN1ObjectIdentifier id_signingTime =
            PKCSObjectIdentifiers.pkcs_9_at_signingTime;           // 1.2.840.113549.1.9.5

    // ESS signing certificate (RFC 2634 / RFC 5035)
    public static final ASN1ObjectIdentifier id_aaSigningCertificate =
            new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.2.12").intern();  // id-smime-aa-signingCertificate

    // ESS signing certificate v2 (RFC 5035 / ETSI EN 319 122)
    public static final ASN1ObjectIdentifier id_aaSigningCertificateV2 =
            new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.2.47").intern();  // id-smime-aa-signingCertificateV2

    // ---- Hash algorithms (NIST / ETSI TS 119 312) ----
    public static final ASN1ObjectIdentifier id_sha256 =
            NISTObjectIdentifiers.id_sha256;                       // 2.16.840.1.101.3.4.2.1

    public static final ASN1ObjectIdentifier id_sha384 =
            NISTObjectIdentifiers.id_sha384;                       // 2.16.840.1.101.3.4.2.2

    public static final ASN1ObjectIdentifier id_sha512 =
            NISTObjectIdentifiers.id_sha512;                       // 2.16.840.1.101.3.4.2.3

    // ---- Signature algorithms ----
    public static final ASN1ObjectIdentifier id_rsaSha256 =
            PKCSObjectIdentifiers.sha256WithRSAEncryption;         // 1.2.840.113549.1.1.11

    public static final ASN1ObjectIdentifier id_rsaSha384 =
            PKCSObjectIdentifiers.sha384WithRSAEncryption;         // 1.2.840.113549.1.1.12

    public static final ASN1ObjectIdentifier id_rsaSha512 =
            PKCSObjectIdentifiers.sha512WithRSAEncryption;         // 1.2.840.113549.1.1.13

    public static final ASN1ObjectIdentifier id_rsassaPss =
            PKCSObjectIdentifiers.id_RSASSA_PSS;                   // 1.2.840.113549.1.1.10

    public static final ASN1ObjectIdentifier id_ecdsaSha256 =
            new ASN1ObjectIdentifier("1.2.840.10045.4.3.2").intern();   // ecdsa-with-SHA256

    public static final ASN1ObjectIdentifier id_ecdsaSha384 =
            new ASN1ObjectIdentifier("1.2.840.10045.4.3.3").intern();   // ecdsa-with-SHA384

    // ---- CMS content types ----
    public static final ASN1ObjectIdentifier id_data =
            PKCSObjectIdentifiers.data;                            // 1.2.840.113549.1.7.1

    // ---- Timestamp (RFC 3161) ----
    public static final ASN1ObjectIdentifier id_ct_TSTInfo =
            new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.1.4").intern(); // id-smime-ct-TSTInfo

    public static final ASN1ObjectIdentifier id_aa_signatureTimeStampToken =
            new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.2.14").intern(); // id-smime-aa-timeStampToken

    // ---- TSP Policy (self-defined for v1) ----
    public static final ASN1ObjectIdentifier id_tsaPolicy =
            new ASN1ObjectIdentifier("1.3.6.1.4.1.99999.1.1").intern(); // custom TSA policy OID for v1

    // ---- Resolve hash OID from string ----
    public static ASN1ObjectIdentifier hashOidFromString(String oid) {
        return switch (oid) {
            case "2.16.840.1.101.3.4.2.1" -> id_sha256;
            case "2.16.840.1.101.3.4.2.2" -> id_sha384;
            case "2.16.840.1.101.3.4.2.3" -> id_sha512;
            default -> new ASN1ObjectIdentifier(oid).intern();
        };
    }
}
