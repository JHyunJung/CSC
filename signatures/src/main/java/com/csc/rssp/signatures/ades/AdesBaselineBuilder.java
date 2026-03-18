package com.csc.rssp.signatures.ades;

/**
 * SG-100 — Strategy interface for all AdES format builders.
 * Each implementation (CAdES, XAdES, PAdES, JAdES) signs a document according to
 * the ETSI standard for that format.
 */
public interface AdesBaselineBuilder {

    /**
     * Sign the document described in the request and return the result bytes.
     * For detached signatures the returned bytes are the signature object only.
     * For enveloped/enveloping the returned bytes are the complete signed document.
     *
     * @param request signing parameters and document
     * @return signed output bytes
     */
    byte[] sign(AdesSignatureRequest request);
}
