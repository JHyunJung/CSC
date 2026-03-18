package com.csc.rssp.common.repository;

import com.csc.rssp.common.entity.Certificate;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface CertificateRepository extends JpaRepository<Certificate, Long> {

    List<Certificate> findByCredential_IdOrderByCertOrderAsc(Long credentialId);

    Optional<Certificate> findByCredential_IdAndCertOrder(Long credentialId, int certOrder);

    Optional<Certificate> findByCertSha256(String certSha256);
}
