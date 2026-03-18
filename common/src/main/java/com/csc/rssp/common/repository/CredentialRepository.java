package com.csc.rssp.common.repository;

import com.csc.rssp.common.entity.Credential;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface CredentialRepository extends JpaRepository<Credential, Long> {

    Optional<Credential> findByCredentialId(String credentialId);

    List<Credential> findByUser_UserId(String userId);

    Page<Credential> findByUser_UserId(String userId, Pageable pageable);

    boolean existsByCredentialId(String credentialId);

    @Query("SELECT c FROM Credential c JOIN FETCH c.certificates JOIN FETCH c.user WHERE c.credentialId = :credentialId")
    Optional<Credential> findByCredentialIdWithCertificates(@Param("credentialId") String credentialId);

    @Query("SELECT c FROM Credential c JOIN FETCH c.keyStore JOIN FETCH c.user WHERE c.credentialId = :credentialId")
    Optional<Credential> findByCredentialIdWithKeyStore(@Param("credentialId") String credentialId);
}
