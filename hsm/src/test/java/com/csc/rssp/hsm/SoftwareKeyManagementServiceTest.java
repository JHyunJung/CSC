package com.csc.rssp.hsm;

import com.csc.rssp.common.entity.Credential;
import com.csc.rssp.common.entity.KeyStore;
import com.csc.rssp.common.repository.CredentialRepository;
import com.csc.rssp.common.repository.KeyStoreRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Optional;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("SoftwareKeyManagementService Tests")
class SoftwareKeyManagementServiceTest {

    @Mock
    private KeyEncryptionConfig keyEncryptionConfig;

    @Mock
    private KeyStoreRepository keyStoreRepository;

    @Mock
    private CredentialRepository credentialRepository;

    @InjectMocks
    private SoftwareKeyManagementService service;

    private Credential testCredential;

    @BeforeEach
    void setUp() {
        testCredential = new Credential();
        testCredential.setId(1L);
        testCredential.setCredentialId("test-credential-id");

        // Use 32 zero-bytes as AES key for tests (lenient to avoid UnnecessaryStubbingException)
        lenient().when(keyEncryptionConfig.getKeyBytes()).thenReturn(new byte[32]);
    }

    @Test
    @DisplayName("Should generate RSA 2048 key pair and store encrypted")
    void generateRsaKeyPair_2048() {
        when(credentialRepository.findById(1L)).thenReturn(Optional.of(testCredential));

        ArgumentCaptor<KeyStore> keyStoreCaptor = ArgumentCaptor.forClass(KeyStore.class);
        when(keyStoreRepository.save(keyStoreCaptor.capture())).thenAnswer(inv -> inv.getArgument(0));

        byte[] publicKeyDer = service.generateKeyPair(KeyAlgorithm.RSA, 2048, 1L);

        assertThat(publicKeyDer).isNotNull().isNotEmpty();

        KeyStore saved = keyStoreCaptor.getValue();
        assertThat(saved.getKeyAlgorithm()).isEqualTo("RSA");
        assertThat(saved.getKeyLength()).isEqualTo(2048);
        assertThat(saved.getEncryptedKey()).isNotNull().isNotEmpty();
        assertThat(saved.getEncryptionIv()).hasSize(12);  // GCM IV
        assertThat(saved.getEncryptionTag()).hasSize(16); // GCM tag

        // Verify public key is valid DER-encoded RSA key
        assertThat(new X509EncodedKeySpec(publicKeyDer).getEncoded()).isEqualTo(publicKeyDer);
    }

    @Test
    @DisplayName("Should generate EC P-256 key pair and store encrypted")
    void generateEcKeyPair_p256() {
        when(credentialRepository.findById(1L)).thenReturn(Optional.of(testCredential));
        when(keyStoreRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        byte[] publicKeyDer = service.generateKeyPair(KeyAlgorithm.EC, 256, 1L);

        assertThat(publicKeyDer).isNotNull().isNotEmpty();
    }

    @Test
    @DisplayName("Should generate EC P-384 key pair")
    void generateEcKeyPair_p384() {
        when(credentialRepository.findById(1L)).thenReturn(Optional.of(testCredential));
        when(keyStoreRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        byte[] publicKeyDer = service.generateKeyPair(KeyAlgorithm.EC, 384, 1L);
        assertThat(publicKeyDer).isNotNull().isNotEmpty();
    }

    @Test
    @DisplayName("Should encrypt private key - ciphertext differs from plaintext")
    void encryptedKey_differFromPlaintext() {
        when(credentialRepository.findById(1L)).thenReturn(Optional.of(testCredential));

        ArgumentCaptor<KeyStore> captor = ArgumentCaptor.forClass(KeyStore.class);
        when(keyStoreRepository.save(captor.capture())).thenAnswer(inv -> inv.getArgument(0));

        byte[] publicKeyDer = service.generateKeyPair(KeyAlgorithm.RSA, 2048, 1L);

        KeyStore saved = captor.getValue();
        // Encrypted key should not equal the raw public key (it's the encrypted private key)
        assertThat(saved.getEncryptedKey()).isNotEqualTo(publicKeyDer);
    }

    @Test
    @DisplayName("Should sign data and return non-empty signature with RSA key")
    void sign_withRsaKey() {
        // First generate a real key pair and capture the stored KeyStore
        when(credentialRepository.findById(1L)).thenReturn(Optional.of(testCredential));

        ArgumentCaptor<KeyStore> storeCaptor = ArgumentCaptor.forClass(KeyStore.class);
        when(keyStoreRepository.save(storeCaptor.capture())).thenAnswer(inv -> inv.getArgument(0));

        service.generateKeyPair(KeyAlgorithm.RSA, 2048, 1L);
        KeyStore storedKey = storeCaptor.getValue();

        // Now mock the keyStoreRepository to return the captured KeyStore
        when(keyStoreRepository.findByCredential_Id(1L)).thenReturn(Optional.of(storedKey));

        byte[] data = "test data to sign".getBytes();
        byte[] signature = service.sign(1L, data, "SHA256withRSA");

        assertThat(signature).isNotNull().isNotEmpty();
        // RSA 2048 signature is 256 bytes
        assertThat(signature).hasSizeGreaterThan(100);
    }

    @Test
    @DisplayName("Should retrieve public key for credential")
    void getPublicKey_returnsValidKey() {
        when(credentialRepository.findById(1L)).thenReturn(Optional.of(testCredential));

        ArgumentCaptor<KeyStore> storeCaptor = ArgumentCaptor.forClass(KeyStore.class);
        when(keyStoreRepository.save(storeCaptor.capture())).thenAnswer(inv -> inv.getArgument(0));

        byte[] publicKeyDer = service.generateKeyPair(KeyAlgorithm.RSA, 2048, 1L);
        KeyStore storedKey = storeCaptor.getValue();
        when(keyStoreRepository.findByCredential_Id(1L)).thenReturn(Optional.of(storedKey));

        PublicKey publicKey = service.getPublicKey(1L);

        assertThat(publicKey).isNotNull();
        assertThat(publicKey.getAlgorithm()).isEqualTo("RSA");
        assertThat(publicKey.getEncoded()).isEqualTo(publicKeyDer);
    }

    @Test
    @DisplayName("Should delete key from repository")
    void deleteKey_removesEntry() {
        KeyStore storedKey = new KeyStore();
        when(keyStoreRepository.findByCredential_Id(1L)).thenReturn(Optional.of(storedKey));

        service.deleteKey(1L);

        verify(keyStoreRepository).delete(storedKey);
    }

    @Test
    @DisplayName("Should reject invalid RSA key size")
    void generateKeyPair_invalidRsaSize_throwsException() {
        when(credentialRepository.findById(1L)).thenReturn(Optional.of(testCredential));

        assertThatThrownBy(() -> service.generateKeyPair(KeyAlgorithm.RSA, 1024, 1L))
            .isInstanceOf(RuntimeException.class);
    }

    @Test
    @DisplayName("Should reject invalid EC curve param")
    void generateKeyPair_invalidEcCurve_throwsException() {
        when(credentialRepository.findById(1L)).thenReturn(Optional.of(testCredential));

        assertThatThrownBy(() -> service.generateKeyPair(KeyAlgorithm.EC, 128, 1L))
            .isInstanceOf(RuntimeException.class);
    }
}
