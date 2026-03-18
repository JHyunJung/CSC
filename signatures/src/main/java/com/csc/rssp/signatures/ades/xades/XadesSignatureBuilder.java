package com.csc.rssp.signatures.ades.xades;

import com.csc.rssp.common.constants.SignedEnvelopeProperty;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.hsm.KeyManagementService;
import com.csc.rssp.signatures.ades.AdesBaselineBuilder;
import com.csc.rssp.signatures.ades.AdesSignatureRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.cert.X509CertificateHolder;
import org.springframework.stereotype.Component;

import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.crypto.dsig.keyinfo.KeyInfoFactory;
import javax.xml.crypto.dsig.keyinfo.X509Data;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.*;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

/**
 * SG-004 — XAdES baseline signature builder (ETSI EN 319 132-1).
 * Uses javax.xml.crypto.dsig (Java built-in XML-DSIG) with Bouncy Castle for cert operations.
 *
 * Canonicalization: Exclusive C14N (http://www.w3.org/2001/10/xml-exc-c14n#)
 *
 * Supported envelope properties:
 *   - enveloped  : signature element inserted into the signed XML document
 *   - detached   : separate XML signature referencing document via Id
 *   - enveloping : signed document wrapped inside the signature Object element
 *
 * The XML-DSIG API requires a real PrivateKey for DOMSignContext. We retrieve the
 * public key from KeyManagementService and use a Bouncy Castle-backed approach where
 * KeyManagementService.sign() is called through an overridden Signature engine.
 * For v1, we use a workaround provider that wraps the KMS sign call.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class XadesSignatureBuilder implements AdesBaselineBuilder {

    private static final String XADES_NS = "http://uri.etsi.org/01903/v1.3.2#";
    private static final String XMLDSIG_NS = "http://www.w3.org/2000/09/xmldsig#";
    private static final String C14N_EXCL = "http://www.w3.org/2001/10/xml-exc-c14n#";
    private static final String ENVELOPED_TRANSFORM =
            "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

    private final KeyManagementService keyManagementService;

    @Override
    public byte[] sign(AdesSignatureRequest request) {
        try {
            // Register custom provider for this signing operation
            XadesKmsProvider kmsProvider = new XadesKmsProvider(
                    keyManagementService, request.credentialId(), request.signAlgorithm());
            Security.addProvider(kmsProvider);

            try {
                return doSign(request, kmsProvider);
            } finally {
                Security.removeProvider(kmsProvider.getName());
            }
        } catch (CscException e) {
            throw e;
        } catch (Exception e) {
            log.error("XAdES signing failed for credentialId={}", request.credentialId(), e);
            throw CscException.serverError("XAdES signing failed: " + e.getMessage());
        }
    }

    private byte[] doSign(AdesSignatureRequest request, XadesKmsProvider kmsProvider)
            throws Exception {
        XMLSignatureFactory fac = XMLSignatureFactory.getInstance("DOM");

        X509Certificate signingCert = loadCertificate(request.signingCertificateDer());

        // Parse or create XML document
        Document doc = parseOrCreateDocument(request.documentBytes(),
                request.signedEnvelopeProperty());

        String signatureId = "Signature-" + UUID.randomUUID().toString().substring(0, 8);
        String signedPropsId = signatureId + "-SignedProperties";

        // Build XAdES QualifyingProperties and pre-attach to document so IDs are registered
        // The SignedProperties element MUST be in the DOM before signing for URI fragment resolution
        Element qualifyingPropertiesEl = buildQualifyingProperties(
                doc, request.signingCertificateDer(), signatureId, signedPropsId);

        // Append QP to document root temporarily so the ID is discoverable by DOMURIDereferencer
        // We add it as a temporary child; it will be moved into the XMLObject by the XMLSignature.sign()
        // Actually: we keep it in the document root so the DOM's getElementById can find it
        doc.getDocumentElement().appendChild(qualifyingPropertiesEl);

        // Now register element ID attributes so DOMURIDereferencer can find them via getElementById
        // The SignedProperties element uses "Id" (capital I) as its ID attribute
        Element spElement = (Element) qualifyingPropertiesEl
                .getElementsByTagNameNS(XADES_NS, "SignedProperties").item(0);
        if (spElement != null) {
            spElement.setIdAttribute("Id", true);
        }

        // For detached/enveloping: register document/object ID elements
        registerIdElements(doc, request.signedEnvelopeProperty());

        // Build references
        List<Reference> references = buildReferences(fac, request.signedEnvelopeProperty());

        // Reference to SignedProperties
        DigestMethod sha256 = fac.newDigestMethod(DigestMethod.SHA256, null);
        Reference signedPropsRef = fac.newReference(
                "#" + signedPropsId,
                sha256,
                List.of(fac.newTransform(C14N_EXCL, (TransformParameterSpec) null)),
                "http://uri.etsi.org/01903#SignedProperties",
                null
        );
        List<Reference> allRefs = new ArrayList<>(references);
        allRefs.add(signedPropsRef);

        CanonicalizationMethod c14n = fac.newCanonicalizationMethod(
                C14N_EXCL, (C14NMethodParameterSpec) null);
        SignatureMethod sigMethod = buildSignatureMethod(fac, request.signAlgorithm());
        SignedInfo signedInfo = fac.newSignedInfo(c14n, sigMethod, allRefs);

        KeyInfo keyInfo = buildKeyInfo(fac, signingCert);

        // QualifyingProperties is already in the DOM — wrap it in XMLObject for ds:Object embedding
        XMLObject xadesObject = fac.newXMLObject(
                List.of(new javax.xml.crypto.dom.DOMStructure(qualifyingPropertiesEl)),
                null, null, null);

        XMLSignature xmlSig = fac.newXMLSignature(
                signedInfo, keyInfo, List.of(xadesObject), signatureId, null);

        // Use the KMS-backed fake private key
        PrivateKey kmsKey = kmsProvider.getKmsPrivateKey(request.signAlgorithm());
        DOMSignContext signContext = new DOMSignContext(kmsKey, doc.getDocumentElement());
        signContext.setProperty("org.apache.jcp.xml.dsig.secureValidation", Boolean.FALSE);

        xmlSig.sign(signContext);

        byte[] result = serializeDocument(doc);
        log.debug("XAdES signature generated: credentialId={}, size={} bytes",
                request.credentialId(), result.length);
        return result;
    }

    /**
     * Register Id attributes on elements that are referenced by fragment URIs.
     * Required so Java DOM's getElementById() can resolve them during signing.
     */
    private void registerIdElements(Document doc, SignedEnvelopeProperty envelopeProperty) {
        if (envelopeProperty == SignedEnvelopeProperty.DETACHED) {
            // Register #document Id
            org.w3c.dom.NodeList nodes = doc.getElementsByTagName("Document");
            for (int i = 0; i < nodes.getLength(); i++) {
                Element el = (Element) nodes.item(i);
                if (el.hasAttribute("Id")) {
                    el.setIdAttribute("Id", true);
                }
            }
        } else if (envelopeProperty == SignedEnvelopeProperty.ENVELOPING) {
            // Register #object-1 Id
            org.w3c.dom.NodeList nodes = doc.getElementsByTagName("Document");
            for (int i = 0; i < nodes.getLength(); i++) {
                Element el = (Element) nodes.item(i);
                if (el.hasAttribute("Id")) {
                    el.setIdAttribute("Id", true);
                }
            }
        }
    }

    private List<Reference> buildReferences(XMLSignatureFactory fac,
                                              SignedEnvelopeProperty envelopeProperty) throws Exception {
        DigestMethod sha256 = fac.newDigestMethod(DigestMethod.SHA256, null);

        if (envelopeProperty == SignedEnvelopeProperty.ENVELOPED) {
            return List.of(fac.newReference(
                    "",
                    sha256,
                    List.of(
                            fac.newTransform(ENVELOPED_TRANSFORM, (TransformParameterSpec) null),
                            fac.newTransform(C14N_EXCL, (TransformParameterSpec) null)
                    ),
                    null, null
            ));
        } else if (envelopeProperty == SignedEnvelopeProperty.DETACHED) {
            return List.of(fac.newReference(
                    "#document",
                    sha256,
                    List.of(fac.newTransform(C14N_EXCL, (TransformParameterSpec) null)),
                    null, null
            ));
        } else {
            // Enveloping
            return List.of(fac.newReference(
                    "#object-1",
                    sha256,
                    List.of(fac.newTransform(C14N_EXCL, (TransformParameterSpec) null)),
                    null, null
            ));
        }
    }

    private Element buildQualifyingProperties(Document doc,
                                               byte[] signingCertDer,
                                               String signatureId,
                                               String signedPropsId) throws Exception {
        Element qp = doc.createElementNS(XADES_NS, "xades:QualifyingProperties");
        qp.setAttribute("Target", "#" + signatureId);
        qp.setAttribute("xmlns:xades", XADES_NS);
        qp.setAttribute("xmlns:ds", XMLDSIG_NS);

        Element sp = doc.createElementNS(XADES_NS, "xades:SignedProperties");
        sp.setAttribute("Id", signedPropsId);
        qp.appendChild(sp);

        Element ssp = doc.createElementNS(XADES_NS, "xades:SignedSignatureProperties");
        sp.appendChild(ssp);

        // Signing time
        Element signingTimeEl = doc.createElementNS(XADES_NS, "xades:SigningTime");
        signingTimeEl.setTextContent(
                DateTimeFormatter.ISO_INSTANT.format(Instant.now().atOffset(ZoneOffset.UTC)));
        ssp.appendChild(signingTimeEl);

        // SigningCertificateV2
        Element scv2 = doc.createElementNS(XADES_NS, "xades:SigningCertificateV2");
        ssp.appendChild(scv2);

        Element certEl = doc.createElementNS(XADES_NS, "xades:Cert");
        scv2.appendChild(certEl);

        byte[] certDigest = java.security.MessageDigest.getInstance("SHA-256")
                .digest(signingCertDer);
        Element certDigestEl = doc.createElementNS(XADES_NS, "xades:CertDigest");
        certEl.appendChild(certDigestEl);

        Element digestMethodEl = doc.createElementNS(XMLDSIG_NS, "ds:DigestMethod");
        digestMethodEl.setAttribute("Algorithm", DigestMethod.SHA256);
        certDigestEl.appendChild(digestMethodEl);

        Element digestValueEl = doc.createElementNS(XMLDSIG_NS, "ds:DigestValue");
        digestValueEl.setTextContent(Base64.getEncoder().encodeToString(certDigest));
        certDigestEl.appendChild(digestValueEl);

        // IssuerSerialV2
        X509CertificateHolder holder = new X509CertificateHolder(signingCertDer);
        org.bouncycastle.asn1.x509.GeneralName gn =
                new org.bouncycastle.asn1.x509.GeneralName(holder.getIssuer());
        org.bouncycastle.asn1.x509.GeneralNames gns =
                new org.bouncycastle.asn1.x509.GeneralNames(gn);
        org.bouncycastle.asn1.x509.IssuerSerial is =
                new org.bouncycastle.asn1.x509.IssuerSerial(gns, holder.getSerialNumber());
        Element issuerSerial = doc.createElementNS(XADES_NS, "xades:IssuerSerialV2");
        issuerSerial.setTextContent(Base64.getEncoder().encodeToString(is.getEncoded()));
        certEl.appendChild(issuerSerial);

        return qp;
    }

    private SignatureMethod buildSignatureMethod(XMLSignatureFactory fac,
                                                  String jcaAlgorithm) throws Exception {
        String methodUri = switch (jcaAlgorithm) {
            case "SHA256withRSA"    -> SignatureMethod.RSA_SHA256;
            case "SHA384withRSA"    -> "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
            case "SHA512withRSA"    -> "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
            case "SHA256withECDSA"  -> "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
            case "SHA384withECDSA"  -> "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
            default -> throw CscException.invalidRequest(
                    "Unsupported XAdES signature algorithm: " + jcaAlgorithm);
        };
        return fac.newSignatureMethod(methodUri, null);
    }

    private KeyInfo buildKeyInfo(XMLSignatureFactory fac, X509Certificate cert) throws Exception {
        KeyInfoFactory kif = fac.getKeyInfoFactory();
        X509Data x509Data = kif.newX509Data(List.of(cert));
        return kif.newKeyInfo(List.of(x509Data));
    }

    private Document parseOrCreateDocument(byte[] documentBytes,
                                            SignedEnvelopeProperty envelopeProperty) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        // XXE prevention — disable external entities and DTDs
        dbf.setFeature(javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        dbf.setXIncludeAware(false);
        dbf.setExpandEntityReferences(false);
        DocumentBuilder db = dbf.newDocumentBuilder();

        if (envelopeProperty == SignedEnvelopeProperty.ENVELOPED && documentBytes != null
                && documentBytes.length > 0) {
            try {
                return db.parse(new ByteArrayInputStream(documentBytes));
            } catch (Exception e) {
                return createWrapperDocument(db, documentBytes);
            }
        } else if (envelopeProperty == SignedEnvelopeProperty.DETACHED) {
            Document doc = db.newDocument();
            Element root = doc.createElement("SignatureContainer");
            root.setAttribute("xmlns:ds", XMLDSIG_NS);
            Element docEl = doc.createElement("Document");
            docEl.setAttribute("Id", "document");
            docEl.setTextContent(Base64.getEncoder().encodeToString(documentBytes));
            root.appendChild(docEl);
            doc.appendChild(root);
            return doc;
        } else {
            // Enveloping
            Document doc = db.newDocument();
            Element root = doc.createElement("SignatureContainer");
            doc.appendChild(root);
            Element obj = doc.createElement("Document");
            obj.setAttribute("Id", "object-1");
            obj.setTextContent(Base64.getEncoder().encodeToString(documentBytes));
            root.appendChild(obj);
            return doc;
        }
    }

    private Document createWrapperDocument(DocumentBuilder db,
                                            byte[] documentBytes) throws Exception {
        Document doc = db.newDocument();
        Element root = doc.createElement("Document");
        root.setTextContent(Base64.getEncoder().encodeToString(documentBytes));
        doc.appendChild(root);
        return doc;
    }

    private byte[] serializeDocument(Document doc) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        Transformer t = tf.newTransformer();
        t.setOutputProperty(javax.xml.transform.OutputKeys.ENCODING, "UTF-8");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        t.transform(new DOMSource(doc), new StreamResult(out));
        return out.toByteArray();
    }

    private X509Certificate loadCertificate(byte[] certDer) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certDer));
    }
}
