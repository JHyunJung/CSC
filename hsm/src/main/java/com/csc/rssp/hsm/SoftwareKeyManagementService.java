package com.csc.rssp.hsm;

import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.entity.KeyStore;
import com.csc.rssp.common.error.CscException;
import com.csc.rssp.common.repository.CredentialRepository;
import com.csc.rssp.common.repository.KeyStoreRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.context.annotation.Primary;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * CR-001 — Software-based key management using Bouncy Castle.
 * Private keys are encrypted with AES-256-GCM before persistence.
 * Private key material NEVER appears in logs or stack traces.
 */
@Slf4j
@Service
@Primary
@RequiredArgsConstructor
public class SoftwareKeyManagementService implements KeyManagementService {

    private static final String AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final int GCM_IV_LENGTH_BYTES = 12;

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private final KeyEncryptionConfig keyEncryptionConfig;
    private final KeyStoreRepository keyStoreRepository;
    private final CredentialRepository credentialRepository;

    @Override
    @Transactional
    public byte[] generateKeyPair(KeyAlgorithm algorithm, int keySizeOrCurveParam, Long credentialId) {
        log.info("Generating {} key pair for credentialId={}", algorithm, credentialId);

        Credential credential = credentialRepository.findById(credentialId)
            .orElseThrow(() -> CscException.invalidRequest("Credential not found: " + credentialId));

        KeyPair keyPair;
        String curveNameForStorage = null;

        try {
            if (algorithm == KeyAlgorithm.RSA) {
                keyPair = generateRsaKeyPair(keySizeOrCurveParam);
            } else if (algorithm == KeyAlgorithm.EC) {
                String curveName = resolveCurveName(keySizeOrCurveParam);
                curveNameForStorage = curveName;
                keyPair = generateEcKeyPair(curveName);
            } else {
                throw CscException.invalidRequest("Unsupported algorithm: " + algorithm);
            }
        } catch (GeneralSecurityException e) {
            log.error("Key generation failed for algorithm={}, sizeOrCurve={}", algorithm, keySizeOrCurveParam);
            throw CscException.serverError("Key generation failed");
        }

        // Encrypt private key with AES-256-GCM
        byte[] privateKeyEncoded = keyPair.getPrivate().getEncoded();
        EncryptedKey encrypted = encryptPrivateKey(privateKeyEncoded);

        // Clear private key bytes from memory
        java.util.Arrays.fill(privateKeyEncoded, (byte) 0);

        // Persist encrypted key
        KeyStore keyStoreEntry = new KeyStore();
        keyStoreEntry.setCredential(credential);
        keyStoreEntry.setKeyAlgorithm(algorithm.name());
        if (algorithm == KeyAlgorithm.RSA) {
            keyStoreEntry.setKeyLength(keySizeOrCurveParam);
        } else {
            keyStoreEntry.setKeyCurve(curveNameForStorage);
        }
        keyStoreEntry.setEncryptedKey(encrypted.ciphertext());
        keyStoreEntry.setEncryptionIv(encrypted.iv());
        keyStoreEntry.setEncryptionTag(encrypted.tag());
        keyStoreEntry.setPublicKeyDer(keyPair.getPublic().getEncoded());
        keyStoreRepository.save(keyStoreEntry);

        log.info("Key pair generated and stored for credentialId={}, algorithm={}", credentialId, algorithm);
        return keyPair.getPublic().getEncoded();
    }

    @Override
    @Transactional(readOnly = true)
    public byte[] sign(Long credentialId, byte[] data, String signAlgorithm) {
        log.debug("Signing data for credentialId={}, algorithm={}", credentialId, signAlgorithm);

        KeyStore keyStoreEntry = keyStoreRepository.findByCredential_Id(credentialId)
            .orElseThrow(() -> CscException.invalidRequest("No key found for credentialId: " + credentialId));

        PrivateKey privateKey = decryptAndLoadPrivateKey(keyStoreEntry);

        try {
            Signature signer = Signature.getInstance(signAlgorithm, BouncyCastleProvider.PROVIDER_NAME);
            signer.initSign(privateKey);
            signer.update(data);
            byte[] signature = signer.sign();
            log.debug("Signing complete for credentialId={}", credentialId);
            return signature;
        } catch (GeneralSecurityException e) {
            log.error("Signing failed for credentialId={}, algorithm={}", credentialId, signAlgorithm);
            throw CscException.serverError("Signing failed");
        }
    }

    @Override
    @Transactional(readOnly = true)
    public PublicKey getPublicKey(Long credentialId) {
        KeyStore keyStoreEntry = keyStoreRepository.findByCredential_Id(credentialId)
            .orElseThrow(() -> CscException.invalidRequest("No key found for credentialId: " + credentialId));

        try {
            KeyFactory keyFactory;
            if ("EC".equals(keyStoreEntry.getKeyAlgorithm())) {
                keyFactory = KeyFactory.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
            } else {
                keyFactory = KeyFactory.getInstance("RSA", BouncyCastleProvider.PROVIDER_NAME);
            }
            return keyFactory.generatePublic(new X509EncodedKeySpec(keyStoreEntry.getPublicKeyDer()));
        } catch (GeneralSecurityException e) {
            log.error("Failed to load public key for credentialId={}", credentialId);
            throw CscException.serverError("Failed to load public key");
        }
    }

    @Override
    @Transactional
    public void deleteKey(Long credentialId) {
        log.info("Deleting key for credentialId={}", credentialId);
        keyStoreRepository.findByCredential_Id(credentialId).ifPresent(keyStoreRepository::delete);
    }

    // ---- Private helpers ----

    private KeyPair generateRsaKeyPair(int keySize) throws GeneralSecurityException {
        if (keySize != 2048 && keySize != 3072 && keySize != 4096) {
            throw CscException.invalidRequest("RSA key size must be 2048, 3072, or 4096 bits, got: " + keySize);
        }
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA", BouncyCastleProvider.PROVIDER_NAME);
        gen.initialize(keySize, new SecureRandom());
        return gen.generateKeyPair();
    }

    private KeyPair generateEcKeyPair(String curveName) throws GeneralSecurityException {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
        gen.initialize(new ECGenParameterSpec(curveName), new SecureRandom());
        return gen.generateKeyPair();
    }

    private String resolveCurveName(int curveParam) {
        return switch (curveParam) {
            case 256 -> "prime256v1";
            case 384 -> "secp384r1";
            case 521 -> "secp521r1";
            default -> throw CscException.invalidRequest(
                "EC curve param must be 256, 384, or 521, got: " + curveParam);
        };
    }

    private EncryptedKey encryptPrivateKey(byte[] privateKeyBytes) {
        try {
            byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
            new SecureRandom().nextBytes(iv);

            SecretKey aesKey = new SecretKeySpec(keyEncryptionConfig.getKeyBytes(), "AES");
            Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
            byte[] ciphertextWithTag = cipher.doFinal(privateKeyBytes);

            // GCM appends the tag at the end
            int ciphertextLen = ciphertextWithTag.length - (GCM_TAG_LENGTH_BITS / 8);
            byte[] ciphertext = new byte[ciphertextLen];
            byte[] tag = new byte[GCM_TAG_LENGTH_BITS / 8];
            System.arraycopy(ciphertextWithTag, 0, ciphertext, 0, ciphertextLen);
            System.arraycopy(ciphertextWithTag, ciphertextLen, tag, 0, tag.length);

            return new EncryptedKey(ciphertext, iv, tag);
        } catch (GeneralSecurityException e) {
            throw CscException.serverError("Failed to encrypt private key");
        }
    }

    private PrivateKey decryptAndLoadPrivateKey(KeyStore keyStoreEntry) {
        try {
            byte[] ciphertext = keyStoreEntry.getEncryptedKey();
            byte[] iv = keyStoreEntry.getEncryptionIv();
            byte[] tag = keyStoreEntry.getEncryptionTag();

            // Reconstruct ciphertext+tag as GCM expects
            byte[] ciphertextWithTag = new byte[ciphertext.length + tag.length];
            System.arraycopy(ciphertext, 0, ciphertextWithTag, 0, ciphertext.length);
            System.arraycopy(tag, 0, ciphertextWithTag, ciphertext.length, tag.length);

            SecretKey aesKey = new SecretKeySpec(keyEncryptionConfig.getKeyBytes(), "AES");
            Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
            byte[] privateKeyBytes = cipher.doFinal(ciphertextWithTag);

            KeyFactory keyFactory;
            if ("EC".equals(keyStoreEntry.getKeyAlgorithm())) {
                keyFactory = KeyFactory.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
            } else {
                keyFactory = KeyFactory.getInstance("RSA", BouncyCastleProvider.PROVIDER_NAME);
            }

            java.security.spec.PKCS8EncodedKeySpec spec =
                new java.security.spec.PKCS8EncodedKeySpec(privateKeyBytes);
            PrivateKey privateKey = keyFactory.generatePrivate(spec);

            // Clear plaintext private key bytes from memory
            java.util.Arrays.fill(privateKeyBytes, (byte) 0);

            return privateKey;
        } catch (GeneralSecurityException e) {
            log.error("Failed to decrypt private key for credential");
            throw CscException.serverError("Failed to decrypt private key");
        }
    }

    /**
     * Internal record holding AES-GCM encrypted key components.
     */
    private record EncryptedKey(byte[] ciphertext, byte[] iv, byte[] tag) {}
}
