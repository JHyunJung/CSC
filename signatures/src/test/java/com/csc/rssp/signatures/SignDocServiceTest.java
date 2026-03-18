package com.csc.rssp.signatures;

import com.csc.rssp.cert.CertificateService;
import com.csc.rssp.common.constants.CscConstants;
import com.csc.rssp.common.dto.signatures.SignDocRequest;
import com.csc.rssp.common.dto.signatures.SignDocResponse;
import com.csc.rssp.common.entity.Certificate;
import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.service.CredentialAccessValidator;
import com.csc.rssp.credentials.service.SadValidator;
import com.csc.rssp.signatures.ades.cades.CadesSignatureBuilder;
import com.csc.rssp.signatures.ades.jades.JadesSignatureBuilder;
import com.csc.rssp.signatures.ades.pades.PadesSignatureBuilder;
import com.csc.rssp.signatures.ades.xades.XadesSignatureBuilder;
import com.csc.rssp.signatures.service.SignDocService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import com.csc.rssp.common.entity.User;

import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * QA-004 — SignDocService unit tests.
 * Verifies format routing, SAD validation, credential resolution, and error cases.
 */
@ExtendWith(MockitoExtension.class)
@DisplayName("SignDocService Tests")
class SignDocServiceTest {

    @Mock
    private CredentialAccessValidator credentialAccessValidator;

    @Mock
    private SadValidator sadValidator;

    @Mock
    private CertificateService certificateService;

    @Mock
    private CadesSignatureBuilder cadesSignatureBuilder;

    @Mock
    private PadesSignatureBuilder padesSignatureBuilder;

    @Mock
    private XadesSignatureBuilder xadesSignatureBuilder;

    @Mock
    private JadesSignatureBuilder jadesSignatureBuilder;

    @InjectMocks
    private SignDocService signDocService;

    private Credential testCredential;
    private Certificate testCertificate;
    private String documentBase64;
    private byte[] fakeSignatureBytes;
    private static final String TEST_USER_ID = "test-user";

    @BeforeEach
    void setUp() throws Exception {
        User testUser = new User();
        testUser.setUserId(TEST_USER_ID);

        testCredential = new Credential();
        testCredential.setId(1L);
        testCredential.setCredentialId("cred-001");
        testCredential.setKeyStatus("enabled");
        testCredential.setKeyAlgorithm("RSA");
        testCredential.setUser(testUser);

        testCertificate = new Certificate();
        testCertificate.setCertDer(new byte[]{0x30, 0x01, 0x02}); // minimal DER stub

        // A small document to sign
        documentBase64 = Base64.getEncoder().encodeToString("Hello, CSC!".getBytes());

        // Fake signature output (CMS/DER stub)
        fakeSignatureBytes = new byte[]{0x30, 0x10, 0x01, 0x02, 0x03};
    }

    // ---- Format routing ----

    @Test
    @DisplayName("Format 'C' routes to CadesSignatureBuilder")
    void signDoc_formatC_routesToCades() {
        setupHappyPath();
        when(cadesSignatureBuilder.sign(any())).thenReturn(fakeSignatureBytes);

        SignDocRequest request = buildRequest("C", "detached");
        SignDocResponse response = signDocService.signDoc(request, TEST_USER_ID);

        verify(cadesSignatureBuilder).sign(any());
        verifyNoInteractions(padesSignatureBuilder, xadesSignatureBuilder, jadesSignatureBuilder);
        assertThat(response.signatureObject()).isNotNull().isNotEmpty();
    }

    @Test
    @DisplayName("Format 'X' routes to XadesSignatureBuilder")
    void signDoc_formatX_routesToXades() {
        setupHappyPath();
        when(xadesSignatureBuilder.sign(any())).thenReturn(fakeSignatureBytes);

        SignDocRequest request = buildRequest("X", "enveloped");
        SignDocResponse response = signDocService.signDoc(request, TEST_USER_ID);

        verify(xadesSignatureBuilder).sign(any());
        verifyNoInteractions(cadesSignatureBuilder, padesSignatureBuilder, jadesSignatureBuilder);
        assertThat(response.documentWithSignature()).isNotNull().isNotEmpty();
    }

    @Test
    @DisplayName("Format 'P' routes to PadesSignatureBuilder")
    void signDoc_formatP_routesToPades() {
        setupHappyPath();
        when(padesSignatureBuilder.sign(any())).thenReturn(fakeSignatureBytes);

        SignDocRequest request = buildRequest("P", "attached");
        SignDocResponse response = signDocService.signDoc(request, TEST_USER_ID);

        verify(padesSignatureBuilder).sign(any());
        verifyNoInteractions(cadesSignatureBuilder, xadesSignatureBuilder, jadesSignatureBuilder);
        assertThat(response.documentWithSignature()).isNotNull().isNotEmpty();
    }

    @Test
    @DisplayName("Format 'J' routes to JadesSignatureBuilder")
    void signDoc_formatJ_routesToJades() {
        setupHappyPath();
        when(jadesSignatureBuilder.sign(any())).thenReturn(fakeSignatureBytes);

        SignDocRequest request = buildRequest("J", "attached");
        SignDocResponse response = signDocService.signDoc(request, TEST_USER_ID);

        verify(jadesSignatureBuilder).sign(any());
        verifyNoInteractions(cadesSignatureBuilder, padesSignatureBuilder, xadesSignatureBuilder);
        assertThat(response.documentWithSignature()).isNotNull().isNotEmpty();
    }

    // ---- Unsupported format ----

    @Test
    @DisplayName("Unsupported format throws invalid_request")
    void signDoc_unsupportedFormat_throwsInvalidRequest() {
        setupHappyPath();

        SignDocRequest request = buildRequest("Z", "detached"); // 'Z' is not a valid format

        assertThatThrownBy(() -> signDocService.signDoc(request, TEST_USER_ID))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");

        verifyNoInteractions(cadesSignatureBuilder, padesSignatureBuilder,
                xadesSignatureBuilder, jadesSignatureBuilder);
    }

    // ---- credential_not_found ----

    @Test
    @DisplayName("Missing credentialID throws credential_not_found")
    void signDoc_credentialNotFound_throwsCredentialNotFound() {
        when(credentialAccessValidator.validateWithCertificates("unknown", TEST_USER_ID))
                .thenThrow(CscException.credentialNotFound("unknown"));

        SignDocRequest request = new SignDocRequest(
                "unknown",
                "sad-value",
                List.of(new SignDocRequest.DocumentEntry(
                        documentBase64, "C", null, null, null, "detached", null, null, null)),
                null, null, null, null, null
        );

        assertThatThrownBy(() -> signDocService.signDoc(request, TEST_USER_ID))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("credential_not_found");
    }

    // ---- invalid_SAD ----

    @Test
    @DisplayName("Missing SAD throws invalid_SAD")
    void signDoc_missingSad_throwsInvalidSad() {
        when(credentialAccessValidator.validateWithCertificates("cred-001", TEST_USER_ID))
                .thenReturn(testCredential);

        SignDocRequest request = new SignDocRequest(
                "cred-001",
                null,  // missing SAD
                List.of(new SignDocRequest.DocumentEntry(
                        documentBase64, "C", null, null, null, "detached", null, null, null)),
                null, null, null, null, null
        );

        assertThatThrownBy(() -> signDocService.signDoc(request, TEST_USER_ID))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");
    }

    @Test
    @DisplayName("Blank SAD throws invalid_SAD")
    void signDoc_blankSad_throwsInvalidSad() {
        when(credentialAccessValidator.validateWithCertificates("cred-001", TEST_USER_ID))
                .thenReturn(testCredential);

        SignDocRequest request = new SignDocRequest(
                "cred-001",
                "   ",  // blank SAD
                List.of(new SignDocRequest.DocumentEntry(
                        documentBase64, "C", null, null, null, "detached", null, null, null)),
                null, null, null, null, null
        );

        assertThatThrownBy(() -> signDocService.signDoc(request, TEST_USER_ID))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");
    }

    @Test
    @DisplayName("SAD validation failure propagates exception")
    void signDoc_sadValidationFailure_propagatesException() {
        when(credentialAccessValidator.validateWithCertificates("cred-001", TEST_USER_ID))
                .thenReturn(testCredential);
        doThrow(CscException.invalidSad("SAD not found"))
                .when(sadValidator).validateAndConsume("bad-sad", "cred-001");

        SignDocRequest request = new SignDocRequest(
                "cred-001",
                "bad-sad",
                List.of(new SignDocRequest.DocumentEntry(
                        documentBase64, "C", null, null, null, "detached", null, null, null)),
                null, null, null, null, null
        );

        assertThatThrownBy(() -> signDocService.signDoc(request, TEST_USER_ID))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");
    }

    // ---- Disabled key ----

    @Test
    @DisplayName("Disabled key throws invalid_request")
    void signDoc_disabledKey_throwsInvalidRequest() {
        when(credentialAccessValidator.validateWithCertificates("cred-001", TEST_USER_ID))
                .thenThrow(CscException.invalidRequest("Credential key is not enabled: cred-001"));

        SignDocRequest request = new SignDocRequest(
                "cred-001",
                "sad-value",
                List.of(new SignDocRequest.DocumentEntry(
                        documentBase64, "C", null, null, null, "detached", null, null, null)),
                null, null, null, null, null
        );

        assertThatThrownBy(() -> signDocService.signDoc(request, TEST_USER_ID))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("invalid_request");
    }

    // ---- Default format routing (no explicit format) ----

    @Test
    @DisplayName("Null signatureFormat defaults to CAdES (detached)")
    void signDoc_nullFormat_defaultsToCades() {
        setupHappyPath();
        when(cadesSignatureBuilder.sign(any())).thenReturn(fakeSignatureBytes);

        // format = null → default CAdES
        SignDocRequest request = new SignDocRequest(
                "cred-001",
                "valid-sad",
                List.of(new SignDocRequest.DocumentEntry(
                        documentBase64, null, null, null, null, null, null, null, null)),
                null, null, null, null, null
        );

        SignDocResponse response = signDocService.signDoc(request, TEST_USER_ID);

        verify(cadesSignatureBuilder).sign(any());
        assertThat(response.signatureObject()).isNotNull();
    }

    // ---- ResponseID uniqueness ----

    @Test
    @DisplayName("ResponseID is unique per signDoc call")
    void signDoc_responseIdIsUnique() {
        setupHappyPath();
        when(cadesSignatureBuilder.sign(any())).thenReturn(fakeSignatureBytes);

        SignDocRequest request = buildRequest("C", "detached");

        String id1 = signDocService.signDoc(request, TEST_USER_ID).responseID();
        String id2 = signDocService.signDoc(request, TEST_USER_ID).responseID();

        assertThat(id1).isNotEqualTo(id2);
    }

    // ---- EC credential defaults to ECDSA ----

    @Test
    @DisplayName("EC credential resolves to SHA256withECDSA algorithm by default")
    void signDoc_ecCredential_usesEcdsaAlgo() {
        testCredential.setKeyAlgorithm("EC");
        when(credentialAccessValidator.validateWithCertificates("cred-001", TEST_USER_ID))
                .thenReturn(testCredential);
        doNothing().when(sadValidator).validateAndConsume(anyString(), anyString());
        when(certificateService.getCertificateChain(1L)).thenReturn(List.of(testCertificate));
        when(cadesSignatureBuilder.sign(any())).thenReturn(fakeSignatureBytes);

        // detached → signatureObject, no per-entry signAlgo
        SignDocRequest request = new SignDocRequest(
                "cred-001",
                "valid-sad",
                List.of(new SignDocRequest.DocumentEntry(
                        documentBase64, "C", null, null, null, "detached", null, null, null)),
                null, null, null, null, null
        );

        SignDocResponse response = signDocService.signDoc(request, TEST_USER_ID);

        assertThat(response.signatureObject()).isNotNull();
        verify(cadesSignatureBuilder).sign(argThat(req ->
                "SHA256withECDSA".equals(req.signAlgorithm())));
    }

    // ---- Detached vs embedded distinction ----

    @Test
    @DisplayName("Detached envelope property produces signatureObject (not documentWithSignature)")
    void signDoc_detachedEnvelope_producesSignatureObject() {
        setupHappyPath();
        when(cadesSignatureBuilder.sign(any())).thenReturn(fakeSignatureBytes);

        SignDocRequest request = buildRequest("C", "detached");
        SignDocResponse response = signDocService.signDoc(request, TEST_USER_ID);

        assertThat(response.signatureObject()).isNotNull().isNotEmpty();
        assertThat(response.documentWithSignature()).isNull();
    }

    @Test
    @DisplayName("Attached envelope property produces documentWithSignature (not signatureObject)")
    void signDoc_attachedEnvelope_producesDocumentWithSignature() {
        setupHappyPath();
        when(padesSignatureBuilder.sign(any())).thenReturn(fakeSignatureBytes);

        SignDocRequest request = buildRequest("P", "attached");
        SignDocResponse response = signDocService.signDoc(request, TEST_USER_ID);

        assertThat(response.documentWithSignature()).isNotNull().isNotEmpty();
        assertThat(response.signatureObject()).isNull();
    }

    // ---- Helpers ----

    private void setupHappyPath() {
        when(credentialAccessValidator.validateWithCertificates("cred-001", TEST_USER_ID))
                .thenReturn(testCredential);
        doNothing().when(sadValidator).validateAndConsume(anyString(), anyString());
        when(certificateService.getCertificateChain(1L)).thenReturn(List.of(testCertificate));
    }

    // ---- Credential ownership ----

    @Test
    @DisplayName("Should throw access_denied when credential belongs to another user")
    void signDoc_wrongOwner_throwsAccessDenied() {
        when(credentialAccessValidator.validateWithCertificates("cred-001", "other-user"))
                .thenThrow(CscException.accessDenied("Credential does not belong to the authenticated user"));

        SignDocRequest request = buildRequest("C", "detached");

        assertThatThrownBy(() -> signDocService.signDoc(request, "other-user"))
                .isInstanceOf(CscException.class)
                .extracting("errorCode")
                .isEqualTo("access_denied");
    }

    // ---- Helpers ----

    private SignDocRequest buildRequest(String format, String envelopeProperty) {
        return new SignDocRequest(
                "cred-001",
                "valid-sad",
                List.of(new SignDocRequest.DocumentEntry(
                        documentBase64, format, null,
                        CscConstants.OID_RSA_SHA256, null,
                        envelopeProperty, null, null, null)),
                null, null, null, null, null
        );
    }
}
