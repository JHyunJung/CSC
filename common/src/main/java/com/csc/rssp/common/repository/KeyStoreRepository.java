package com.csc.rssp.common.repository;

import com.csc.rssp.common.entity.KeyStore;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface KeyStoreRepository extends JpaRepository<KeyStore, Long> {

    Optional<KeyStore> findByCredential_CredentialId(String credentialId);

    Optional<KeyStore> findByCredential_Id(Long credentialId);
}
