package com.csc.rssp.signatures.ades.pades;

import com.csc.rssp.common.constants.SignedEnvelopeProperty;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.signatures.ades.AdesBaselineBuilder;
import com.csc.rssp.signatures.ades.AdesSignatureRequest;
import com.csc.rssp.signatures.ades.cades.CadesSignatureBuilder;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureInterface;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Calendar;
import java.util.TimeZone;

/**
 * SG-005 — PAdES baseline signature builder (ETSI EN 319 142-1).
 * Uses Apache PDFBox 3.x for PDF manipulation and reuses SG-003 CAdES CMS layer.
 *
 * ByteRange management is handled by PDFBox automatically.
 * SubFilter: ETSI.CAdES.detached (PAdES-specific).
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class PadesSignatureBuilder implements AdesBaselineBuilder {

    private final CadesSignatureBuilder cadesSignatureBuilder;

    @Override
    public byte[] sign(AdesSignatureRequest request) {
        // ADES-M2: PAdES only supports attached (embedded) envelope property
        if (request.signedEnvelopeProperty() == SignedEnvelopeProperty.DETACHED) {
            throw CscException.invalidRequest("PAdES only supports attached signed envelope property");
        }

        try {
            ByteArrayOutputStream outputStream = new ByteArrayOutputStream();

            try (PDDocument doc = Loader.loadPDF(request.documentBytes())) {
                PDSignature signature = new PDSignature();
                signature.setFilter(PDSignature.FILTER_ADOBE_PPKLITE);
                // PAdES-specific subfilter per ETSI EN 319 142 — ETSI.CAdES.detached
                signature.setSubFilter(PDSignature.SUBFILTER_ETSI_CADES_DETACHED);
                signature.setName("CSC RSSP Signer");
                signature.setSignDate(Calendar.getInstance(TimeZone.getTimeZone("UTC")));

                // SignatureInterface: called by PDFBox with the PDF bytes to be signed
                SignatureInterface signatureInterface = content -> {
                    byte[] pdfContent = readAllBytes(content);
                    // Build detached CMS signature over PDF byte range content
                    AdesSignatureRequest cadesRequest = new AdesSignatureRequest(
                            pdfContent,
                            request.signingCertificateDer(),
                            request.certificateChainDer(),
                            request.credentialId(),
                            request.signAlgorithm(),
                            request.signatureQualifier(),
                            request.conformanceLevel(),
                            SignedEnvelopeProperty.DETACHED
                    );
                    return cadesSignatureBuilder.sign(cadesRequest);
                };

                doc.addSignature(signature, signatureInterface);
                doc.saveIncremental(outputStream);
            }

            byte[] result = outputStream.toByteArray();
            log.debug("PAdES signature generated: credentialId={}, size={} bytes",
                    request.credentialId(), result.length);
            return result;

        } catch (CscException e) {
            throw e;
        } catch (Exception e) {
            log.error("PAdES signing failed for credentialId={}", request.credentialId(), e);
            throw CscException.serverError("PAdES signing failed: " + e.getMessage());
        }
    }

    private byte[] readAllBytes(InputStream inputStream) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int bytesRead;
        while ((bytesRead = inputStream.read(chunk)) != -1) {
            buffer.write(chunk, 0, bytesRead);
        }
        return buffer.toByteArray();
    }
}
