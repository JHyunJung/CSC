# CSC API V2.2 RSSP Server — Action Plan

**Version**: 1.1
**Date**: 2026-02-28
**Source PRD**: CSC API V2.2.0.0 Specification (2025-11-04) — "Architectures and protocols for remote signature applications"
**Context**: Company Project (Enterprise)
**Status**: Draft

---

## 1. Executive Summary

Build a CSC API V2.2 compliant Remote Signing Service Provider (RSSP) server using Java Spring Boot. The server will expose standard REST APIs for remote electronic signature creation, covering OAuth 2.0 authorization, credential lifecycle management, and signature operations (signHash + signDoc with CAdES/XAdES/PAdES/JAdES). All 4 AdES signature formats will be implemented directly using Bouncy Castle without external AdES libraries (e.g., EU DSS), requiring a custom AdES baseline layer. Software-based key management is used initially, with a PKCS#11 abstraction layer for future HSM migration. Executed by a solo full-time developer with no hard deadline; quality and spec compliance take priority over speed. Estimated total effort: **21–22 weeks**.

---

## 2. Scope Confirmation

### In Scope (v1)

| Priority | Feature | Complexity | Notes |
|----------|---------|------------|-------|
| P0 | `info` API (mandatory per spec) | Low | Must return `specs: "2.2.0.0"`, supported methods, signAlgorithms, signature_formats |
| P0 | OAuth 2.0 Authorization Server | High | Authorization Code + PKCE (mandatory), Client Credentials, Refresh Token flows |
| P0 | `oauth2/authorize`, `oauth2/token`, `oauth2/revoke` | High | 4 scopes: service, credential, credential-creation, credential-deletion |
| P0 | `credentials/list`, `credentials/info` | Medium | Certificate chain return, auth/mode, SCAL level, multisign info |
| P0 | `signatures/signHash` | High | Single/multi hash signing, SAD/OAuth token validation |
| P1 | `credentials/authorize`, `credentials/sendOTP` | Medium | Explicit authorization with PIN + OTP, SAD issuance |
| P1 | `credentials/create`, `credentials/delete` | Medium | Key pair generation, X.509 cert issuance, credential-creation/deletion authorization |
| P1 | `signatures/signDoc` (CAdES, XAdES, PAdES, JAdES) | Very High | Full AdES signature creation for 4 formats, signatureQualifier support |
| P1 | `signatures/timestamp` | Medium | RFC 3161 timestamp token generation |
| P1 | `auth/login`, `auth/revoke` | Low | HTTP Basic auth fallback, token revocation |
| P1 | `oauth2/pushed_authorize` | Medium | PAR (RFC 9126) support |
| P1 | Rich Authorization Requests (RAR) | Medium | RFC 9396 authorization_details for credential scope |
| P2 | `credentials/authorizeCheck`, `credentials/getChallenge` | Medium | SCAL2 challenge-response flow |
| P2 | `credentials/extendTransaction` | Low | Multi-signature transaction extension |
| P2 | `signatures/signPolling` | Medium | Asynchronous operation mode |
| P2 | Electronic Seal automation | Medium | Client Credentials + Mutual TLS for batch sealing |
| P2 | `account_token` JWT verification | Low | Restricted AS access support |

### Deferred (v2+)

| Feature | Reason |
|---------|--------|
| Short-Lived Credential full lifecycle | Spec notes "future release" for multi-transaction management |
| EUDI Wallet / OID4VC integration | Requires CSC Data Model V1.0.0 stabilization (gap resolution Q1 2026) |
| Signature validation API | Explicitly out of CSC API V2.2 scope |
| HSM hardware integration | Start with software key management; HSM migration via PKCS#11 abstraction in v2 |
| OAuth 2.0 Dynamic Client Registration | RFC 7591 — nice to have, not required by spec |

---

## 3. Task Breakdown (WBS)

### 3.1 Backend — Core Infrastructure

| ID | Task | Description | Estimated Effort | Dependencies | Priority |
|----|------|-------------|-----------------|--------------|----------|
| BE-001 | Spring Boot multi-module project scaffolding | Create Gradle multi-module structure: common, auth, credentials, signatures, hsm, cert, app | 2d | - | P0 |
| BE-002 | CSC API common DTOs | Define all request/response JSON models per CSC V2.2 spec (Jackson annotations) | 3d | BE-001 | P0 |
| BE-003 | Global error handling | Implement CSC standard error response format (`error`, `error_description`) with HTTP status codes (400/401/429/500/501/503) | 1d | BE-001 | P0 |
| BE-004 | TLS configuration | HTTPS mandatory, TLS 1.2+ support, SSL disabled, certificate setup | 1d | BE-001 | P0 |
| BE-005 | Base URI routing | Configure `/csc/v2/` base path routing for all API endpoints | 0.5d | BE-001 | P0 |
| BE-006 | `clientData` parameter support | Implement optional clientData handling across all API methods | 0.5d | BE-002 | P1 |
| BE-007 | OpenAPI 3.0 integration | springdoc-openapi setup, CSC API spec alignment, Swagger UI | 1d | BE-002 | P1 |
| BE-008 | `info` API implementation | Return specs, name, logo, region, lang, authType, oauth2, methods, signAlgorithms, signature_formats, conformance_levels, documentTypes | 2d | BE-002, BE-005 | P0 |
| BE-009 | Database schema design | Users, credentials, certificates, tokens, OTP, audit log tables in MariaDB | 2d | BE-001 | P0 |
| BE-010 | JPA entity & repository layer | Entities for all DB tables, Spring Data JPA repositories | 2d | BE-009 | P0 |

### 3.2 Backend — Authentication & Authorization

| ID | Task | Description | Estimated Effort | Dependencies | Priority |
|----|------|-------------|-----------------|--------------|----------|
| AU-001 | Spring Authorization Server setup | Configure OAuth 2.0 AS with Spring Authorization Server | 3d | BE-001, BE-009 | P0 |
| AU-002 | OAuth 2.0 scope definitions | Register 4 scopes: `service`, `credential`, `credential-creation`, `credential-deletion` | 1d | AU-001 | P0 |
| AU-003 | `oauth2/authorize` endpoint | Authorization Code flow with scope-specific parameters (credentialID, signatureQualifier, numSignatures, hashes, hashAlgorithmOID) | 3d | AU-001, AU-002 | P0 |
| AU-004 | PKCE mandatory enforcement | RFC 7636 with S256 method, reject requests without code_challenge | 1d | AU-003 | P0 |
| AU-005 | `oauth2/token` endpoint | Authorization Code, Client Credentials, Refresh Token grant types; credentialID return for signature qualifier flows | 2d | AU-003 | P0 |
| AU-006 | `oauth2/revoke` endpoint | RFC 7009 token revocation (access_token + refresh_token), immediate invalidation | 1d | AU-005 | P0 |
| AU-007 | `oauth2/pushed_authorize` endpoint | PAR (RFC 9126) — push authorization payload, return request_uri, client authentication | 2d | AU-003 | P1 |
| AU-008 | Rich Authorization Requests (RAR) | RFC 9396 `authorization_details` support for credential type with documentDigests, signatureQualifier, hashAlgorithmOID | 3d | AU-003 | P1 |
| AU-009 | `auth/login` implementation | HTTP Basic Authentication, access_token + refresh_token issuance, rememberMe support | 1.5d | BE-010 | P1 |
| AU-010 | `auth/revoke` implementation | Service token/refresh token revocation via Bearer auth | 1d | AU-009 | P1 |
| AU-011 | Scope-based access control | Enforce scope rules: credential scope grants service auth for credentials/info + signatures/signHash; credential-creation grants credentials/create, etc. | 2d | AU-002, AU-005 | P0 |
| AU-012 | `account_token` JWT verification | HMAC-SHA256 JWT validation for restricted AS access (sub, iat, jti, iss, azp claims) | 1d | AU-003 | P2 |
| AU-013 | Electronic Seal auth flows | Client Credentials grant for automated sealing, Mutual TLS client cert auth option | 2d | AU-005 | P2 |

### 3.3 Backend — Credential Management

| ID | Task | Description | Estimated Effort | Dependencies | Priority |
|----|------|-------------|-----------------|--------------|----------|
| CR-001 | Software key management module | RSA/ECDSA key pair generation, secure storage, PKCS#11-like interface abstraction for future HSM migration | 3d | BE-001 | P0 |
| CR-002 | X.509 certificate module | Bouncy Castle-based cert generation, CSR creation, certificate chain management, cert status tracking (valid/expired/revoked/suspended) | 3d | CR-001 | P0 |
| CR-003 | `credentials/list` implementation | Return credentialIDs with optional credentialInfo, certificates (none/single/chain), certInfo, authInfo; userID handling per authType | 2d | BE-010, CR-002 | P0 |
| CR-004 | `credentials/info` implementation | Full credentialInfo: key (status/algo/len/curve), cert (status/certificates/issuerDN/serialNumber/subjectDN/validFrom/validTo), auth (mode/expression/objects), SCAL, multisign, lang | 2d | CR-003 | P0 |
| CR-005 | `credentials/create` implementation | credentialCreationRequest processing, key generation, cert issuance, credential-creation authorization enforcement | 3d | CR-001, CR-002, AU-011 | P1 |
| CR-006 | `credentials/delete` implementation | credentialDeletionRequest processing, optional cert revocation (revocationReason), credential-deletion authorization enforcement | 1.5d | CR-003, AU-011 | P1 |
| CR-007 | `credentials/authorize` implementation | Explicit authorization: PIN + OTP verification, SAD generation with numSignatures limit, hash binding for SCAL2 | 3d | CR-004, CR-009 | P1 |
| CR-008 | SAD management | SAD generation, expiration, single-use enforcement, numSignatures counter, hash-to-SAD binding (SCAL2) | 2d | CR-007 | P1 |
| CR-009 | `credentials/sendOTP` implementation | OTP generation, SMS/email dispatch integration, OTP expiration management | 2d | BE-010 | P1 |
| CR-010 | `credentials/authorizeCheck` implementation | SAD validity check endpoint | 1d | CR-008 | P2 |
| CR-011 | `credentials/getChallenge` implementation | SCAL2 authorization challenge generation | 1.5d | CR-007 | P2 |
| CR-012 | `credentials/extendTransaction` implementation | Extend multi-signature transaction SAD validity | 1d | CR-008 | P2 |

### 3.4 Backend — Signature Operations

| ID | Task | Description | Estimated Effort | Dependencies | Priority |
|----|------|-------------|-----------------|--------------|----------|
| SG-001 | `signatures/signHash` implementation | Raw digital signature from hash values (single + batch), SAD or OAuth credential-scoped token validation, signAlgo + signAlgoParams support | 3d | CR-001, CR-008, AU-011 | P0 |
| SG-002 | Signature algorithm support | RSA (PKCS#1 v1.5, PSS), ECDSA (P-256, P-384), algorithm OID mapping per ETSI TS 119 312 | 2d | CR-001 | P0 |
| SG-100 | AdES baseline utility layer (Bouncy Castle) | Common AdES building blocks: ASN.1 SignedData builder, SignerInfo construction, signed/unsigned attribute handling, certificate reference embedding, OID registry, Base64/DER encoding utilities. This is the foundation for all 4 AdES format implementations. | 5d | SG-002, CR-002 | P1 |
| SG-003 | CAdES signature implementation | CMS-based AdES signatures (ETSI EN 319 122-1) built on SG-100 baseline. Detached/Attached/Parallel envelope properties. SignedData + SignerInfo + ESSCertIDv2 construction via Bouncy Castle CMSSignedDataGenerator. | 7d | SG-001, SG-100 | P1 |
| SG-004 | XAdES signature implementation | XML-based AdES signatures (ETSI EN 319 132-1) built on SG-100 baseline. Enveloped/Enveloping/Detached envelope properties. XML-DSIG + XAdES qualifying properties, canonicalization (C14N), reference/transform handling via Bouncy Castle + javax.xml.crypto. | 8d | SG-001, SG-100 | P1 |
| SG-005 | PAdES signature implementation | PDF-based AdES signatures (ETSI EN 319 142-1) built on SG-100 baseline. Certification/Revision envelope properties. PDF signature dictionary construction, incremental update, ByteRange calculation. Requires Apache PDFBox for PDF manipulation + Bouncy Castle for CMS layer. | 8d | SG-001, SG-100, SG-003 | P1 |
| SG-006 | JAdES signature implementation | JSON-based AdES signatures (ETSI TS 119 182-1) built on SG-100 baseline. Detached/Attached envelope properties. JWS (RFC 7515) structure with etsiU/etsiP headers, JSON serialization. Relatively simpler than CAdES/XAdES/PAdES due to JWS foundation. | 5d | SG-001, SG-100 | P1 |
| SG-007 | `signatures/signDoc` orchestration | signatureQualifier routing, documentDigests + document input modes (sod/sfd), format + envelope_properties dispatch, conformance_levels (AdES-B-B, AdES-B-T), validationInfo option | 3d | SG-003, SG-004, SG-005, SG-006 | P1 |
| SG-008 | `signatures/timestamp` implementation | RFC 3161 timestamp token generation, hash algorithm support, TSA integration (Bouncy Castle TimeStampRequest/Response) | 2d | SG-002 | P1 |
| SG-009 | Multi-signature transaction support | numSignatures-based batch signing, signHash multi-call within single SAD, extendTransaction coordination | 2d | SG-001, CR-008 | P1 |
| SG-010 | `signatures/signPolling` implementation | Asynchronous operation mode, polling-based signature result retrieval | 2d | SG-007 | P2 |
| SG-011 | Short-Lived Credential signing flow | On-the-fly credential creation → sign → revoke within signDoc, signatureQualifier-based routing | 2d | CR-005, SG-007 | P2 |
| SG-012 | validationInfo response support | Include OCSP/CRL data in signDoc response when requested | 2d | SG-007, CR-002 | P2 |

### 3.5 Infrastructure / DevOps

| ID | Task | Description | Estimated Effort | Dependencies | Priority |
|----|------|-------------|-----------------|--------------|----------|
| INF-001 | Docker Compose environment | MariaDB + Spring Boot app + (optional SoftHSM2) containers, network isolation | 1.5d | BE-001 | P0 |
| INF-002 | GitLab CI/CD pipeline | Build → test → Docker image build → deploy stages, closed network configuration | 2d | INF-001 | P0 |
| INF-003 | Environment-specific configuration | Spring profiles (local/dev/staging/prod), externalized secrets management | 1d | BE-001 | P0 |
| INF-004 | Database migration setup | Flyway or Liquibase for schema versioning | 1d | BE-009 | P1 |
| INF-005 | Rate limiting | 429 Too Many Requests implementation (Spring Cloud Gateway or bucket4j) | 1d | BE-005 | P1 |
| INF-006 | Audit logging | All API calls logged with timestamp, userID, method, result for compliance | 1d | BE-003 | P1 |
| INF-007 | Health check & monitoring | Spring Actuator endpoints, basic monitoring setup | 0.5d | BE-001 | P2 |

### 3.6 Quality Assurance / Testing

| ID | Task | Description | Estimated Effort | Dependencies | Priority |
|----|------|-------------|-----------------|--------------|----------|
| QA-001 | Unit test framework setup | JUnit 5 + Mockito configuration, test coverage targets | 1d | BE-001 | P0 |
| QA-002 | Auth module unit tests | OAuth 2.0 flow tests, scope validation, PKCE verification, token lifecycle | 2d | AU-005 | P0 |
| QA-003 | Credential module unit tests | CRUD operations, authorization flow, SAD lifecycle, OTP flow | 2d | CR-007 | P1 |
| QA-004 | Signature module unit tests | signHash verification, AdES baseline layer tests, each AdES format output validation (CAdES/XAdES/PAdES/JAdES), timestamp token verification. Extra effort due to custom Bouncy Castle implementation — requires ASN.1 structure validation and cross-tool verification (e.g., Adobe Reader for PAdES). | 5d | SG-007 | P1 |
| QA-005 | Integration tests (Testcontainers) | Full API integration tests with MariaDB testcontainer | 2d | QA-002, QA-003 | P1 |
| QA-006 | E2E workflow tests (CSC Spec Section 13) | All 13 interaction scenarios from spec: Basic Auth flow, OAuth flow, PIN-protected, OTP-protected, mobile app, PIN+OTP, OAuth credential auth, signature qualifier, PAR+RAR, RSSP-managed auth, batch sign, multi-sign PDF, SDR for signDoc | 5d | SG-007, AU-008 | P1 |
| QA-007 | Security testing | TLS config validation, OAuth security BCP compliance, SAD replay prevention, SCAL1/SCAL2 verification | 2d | QA-006 | P1 |
| QA-008 | Load testing (Electronic Seal scenario) | Batch document sealing performance under load | 1d | SG-007, AU-013 | P2 |

### 3.7 Documentation

| ID | Task | Description | Estimated Effort | Dependencies | Priority |
|----|------|-------------|-----------------|--------------|----------|
| DOC-001 | OpenAPI 3.0 spec finalization | Complete API documentation aligned with CSC V2.2, Swagger UI deployment | 2d | SG-007 | P1 |
| DOC-002 | Deployment guide | Docker image build, environment config, closed network setup guide | 1d | INF-002 | P1 |
| DOC-003 | API test collection | Postman/cURL examples for all endpoints with sample requests/responses | 2d | QA-006 | P1 |
| DOC-004 | HSM migration guide | PKCS#11 interface abstraction documentation, SoftHSM2 → production HSM transition steps | 1d | CR-001 | P2 |

---

## 4. Dependency Map

### Critical Path

```
BE-001 → BE-009 → BE-010 → AU-001 → AU-002 → AU-003 → AU-004 → AU-005
                                                                      ↓
                              CR-001 → CR-002 → CR-003 → CR-004 → CR-007 → CR-008
                                                                              ↓
                                SG-002 → SG-100 (AdES baseline) → SG-003 → SG-004 → SG-005 → SG-006 → SG-007
                                                                                                          ↓
                                                                                                      QA-004 → QA-006 → QA-007
```

**Critical path estimated duration**: ~21 weeks

The longest chain runs through: project setup → DB → auth system → credential management → AdES baseline layer (5d) → all 4 AdES format implementations (28d) → orchestration → testing. The AdES implementation block (SG-100 + SG-003~SG-006 + SG-007) is **36 working days (~7.2 weeks)** — the dominant bottleneck. This is the direct consequence of building all 4 formats on Bouncy Castle without an AdES framework like EU DSS.

**Note**: SG-005 (PAdES) depends on SG-003 (CAdES) because PAdES embeds a CMS signature inside PDF. The other formats (XAdES, JAdES) can theoretically be parallelized but solo developer makes this sequential.

### External Dependencies

| Dependency | Type | Impact if Delayed | Mitigation |
|------------|------|-------------------|------------|
| Bouncy Castle library (bcprov + bcpkix + bcmail) | Library | High — blocks all crypto, cert, and AdES operations | Well-established library, low risk of unavailability. Pre-download JAR + sources for closed network. |
| Apache PDFBox | Library | High — blocks PAdES implementation (SG-005) | Stable, widely used. Required for PDF signature dictionary manipulation, incremental update, ByteRange. Pre-download for closed network. |
| Spring Authorization Server | Framework | High — blocks all OAuth flows | Stable GA release available; fallback to manual OAuth implementation if needed |
| ETSI AdES standards (EN 319 122/132/142, TS 119 182) | Specification | High — blocks signDoc implementation | Acquire spec documents early; study EU DSS source code (read-only, LGPL) as implementation reference for correctness |
| OTP delivery service (SMS/Email) | External Service | Medium — blocks sendOTP | Mock OTP in dev; design pluggable provider interface |
| Closed network package availability | Infrastructure | Medium — blocks dependency installation | Pre-download all Maven dependencies; maintain internal artifact repository |

---

## 5. Milestones & Checkpoints

| # | Milestone | Target Week | Key Deliverables | Success Criteria |
|---|-----------|-------------|------------------|------------------|
| M1 | Foundation Complete | Week 2 | Multi-module project running, `info` API responding, DB schema created, Docker Compose working | `POST /csc/v2/info` returns valid V2.2 response |
| M2 | Auth System Complete | Week 5 | OAuth 2.0 AS operational, 4 scopes working, PKCE enforced, auth/login functional | Authorization Code + PKCE flow issues valid access_token for all scopes |
| M3 | Credential Management Complete | Week 8 | Full credential CRUD, explicit authorization (PIN+OTP), SAD issuance working | credentials/list → credentials/authorize → SAD issued → verified |
| M4 | signHash + AdES Baseline Operational | Week 10 | Raw hash signing with RSA + ECDSA, SAD validation, AdES baseline utility layer complete | signHash produces valid signature; AdES ASN.1 builder passes unit tests |
| M5 | CAdES + PAdES Complete | Week 14 | CAdES and PAdES signature creation operational (PAdES depends on CAdES CMS layer) | CAdES detached/attached signatures validate; PAdES-signed PDF opens and verifies in Adobe Reader |
| M6 | XAdES + JAdES Complete | Week 17 | All 4 AdES formats operational, timestamp working, signDoc orchestration complete | Each format produces spec-compliant signed output; cross-tool verification passed |
| M7 | E2E Validated & Production Ready | Week 21 | All 13 CSC workflows passing, security tested, documented, Docker image ready | Full E2E test suite green, OpenAPI docs published, deployment guide complete |

### Checkpoint Schedule

| Checkpoint | Timing | Purpose |
|------------|--------|---------|
| Weekly self-review | Every Friday | Review progress against plan, adjust estimates, update risk status |
| Post-milestone review | After each M1–M7 | Validate deliverables against success criteria, decide if rework needed |
| Mid-project architecture review | Week 8 (after M3) | Reassess PKCS#11 abstraction design and AdES baseline layer approach before signature implementation begins |
| AdES format checkpoint | Week 14 (after M5) | Evaluate CAdES + PAdES quality; decide if XAdES/JAdES approach needs adjustment based on lessons learned |
| Pre-release security audit | Week 20 | TLS, OAuth, SAD security verification before final milestone |

---

## 6. Risk Assessment & Mitigation

| # | Risk | Probability | Impact | Mitigation Strategy | Contingency |
|---|------|-------------|--------|---------------------|-------------|
| R1 | AdES 4-format Bouncy Castle implementation exceeds estimate | High | High | Build a shared AdES baseline layer (SG-100) first to maximize code reuse across formats. Implement CAdES first (simplest CMS structure), then PAdES (reuses CAdES CMS layer), then JAdES (JWS-based, relatively simple), then XAdES (most complex XML-DSIG). Each format builds on lessons from the previous. Reference ETSI spec examples and EU DSS source code (read-only) for correctness validation. | Defer XAdES to v1.1 (most complex, least commonly required); deliver CAdES + PAdES + JAdES in v1.0. This saves ~8 days. |
| R2 | Spring Authorization Server customization complexity (RAR/PAR) | Medium | High | Start with basic Authorization Code + PKCE; add PAR/RAR incrementally; study Spring AS extension points early | Implement PAR/RAR as custom endpoints outside Spring AS if extension is too complex |
| R3 | Software key management → HSM migration breaks interfaces | Medium | Medium | Design PKCS#11-like abstraction layer from day 1; use Strategy pattern for key operations (generate, sign, delete) | HSM migration becomes separate project phase with dedicated refactoring sprint |
| R4 | SCAL2 hash-to-SAD binding implementation complexity | Medium | Medium | Implement SCAL1 first; study CEN EN 419 241-1 spec thoroughly before SCAL2 implementation | Ship with SCAL1 only in v1; SCAL2 in v1.1 |
| R5 | Solo developer bottleneck — illness/burnout | Medium | High | Maintain sustainable pace (no overtime); comprehensive test coverage enables safe resumption after breaks | Document architectural decisions continuously; codebase should be resumable by another developer |
| R6 | Closed network dependency resolution | Low | Medium | Pre-stage all Maven/npm dependencies in internal repository; Docker images pre-built | Maintain offline dependency bundle updated monthly |
| R7 | CSC Data Model V1.0.0 spec changes (gap resolution ongoing) | Low | Low | Isolate DM-referenced types in separate DTO layer; follow CSC announcements | Update DTOs when final DM spec released; abstraction layer minimizes blast radius |
| R8 | Bouncy Castle AdES output fails ETSI conformance testing | Medium | High | Study ETSI EN 319 122/132/142 specs thoroughly before implementation; validate each format against EU DSS-generated reference signatures; test PAdES in Adobe Reader, CAdES/XAdES with external validators | Engage ETSI conformance testing service or use EU DSS test suite for validation; fix non-compliant ASN.1/XML structures iteratively |

---

## 7. Open Items

| # | Item | Impact | Decision Needed By |
|---|------|--------|--------------------|
| 1 | ~~EU DSS library usage~~ → **RESOLVED: Bouncy Castle direct implementation** | AdES baseline layer (SG-100) added; total signature effort increased from 19d to 36d | Resolved |
| 2 | OTP delivery mechanism — SMS gateway or email-only for v1? | Affects CR-009 implementation and external dependency | Before Phase 3 start (Week 6) |
| 3 | Target SCAL level for v1 — SCAL1 only or SCAL1+SCAL2? | Significantly affects CR-007, CR-008, CR-011 complexity | Before Phase 3 start (Week 6) |
| 4 | Certificate Authority (CA) integration — self-signed CA or external CA? | Affects CR-002, CR-005 design and trust chain | Before Phase 3 start (Week 6) |
| 5 | Specific conformance_levels required? (AdES-B-B, AdES-B-T, AdES-B-LT, AdES-B-LTA) | Higher levels require OCSP/CRL/timestamp embedding, increasing SG-007 complexity | Before Phase 4 start (Week 9) |
| 6 | Production HSM vendor/model for future migration? | Affects CR-001 PKCS#11 abstraction design decisions | TBD (before v2 planning) |
| 7 | Is OAuth 2.0 Authorization Server Metadata (RFC 8414) discovery required for v1? | Affects `info` response (oauth2 vs oauth2Issuer) | Before Phase 2 start (Week 3) |
| 8 | Apache PDFBox version for PAdES — 2.x (stable) or 3.x (newer API)? | Affects SG-005 implementation approach and API surface | Before Phase 4 start (Week 9) |
| 9 | XAdES canonicalization method — Exclusive C14N only, or also Inclusive C14N? | Affects SG-004 complexity; most modern implementations use Exclusive only | Before SG-004 start (~Week 14) |

---

*Generated from CSC API V2.2.0.0 Specification by AP Generator — 2026-02-28 (v1.1 — Updated for Bouncy Castle direct implementation)*
