# Project Status — CSC API V2.2 RSSP Server

**Last Updated**: 2026-02-28
**Current Phase**: Phase 5 — QA & Improvement (Sprint 5 COMPLETED)
**Overall Progress**: 56/59 tasks complete
**Current Milestone**: M7 (Target: Week 21)

---

## Agent Roster

| Agent | Status | Assigned Tasks | Created | Last Active |
|-------|--------|---------------|---------|-------------|
| pm | 🟢 Active | Always | Sprint 0 | Sprint 5 |
| backend-dev | 🔴 Removed | BE-001~010, QA-001 (done) | Sprint 1 | Sprint 1 |
| devops-engineer | 🔴 Removed | INF-001,003,004,005,006 (done) | Sprint 1/3 | Sprint 3 |
| auth-specialist | 🔴 Removed | AU-001~011 (done) | Sprint 2 | Sprint 2 |
| cert-engineer | 🔴 Removed | CR-001~009 (done) | Sprint 3 | Sprint 3 |
| crypto-engineer | 🔴 Removed | SG-001~009 (done) | Sprint 4 | Sprint 4 |
| qa-tester | 🔴 Removed | QA-004~007 (done) | Sprint 5 | Sprint 5 |

---

## Sprint 1 — COMPLETED (Phase 1: Foundation, Week 1-2)

| Task ID | Task | Agent | Status | Notes |
|---------|------|-------|--------|-------|
| BE-001 | Spring Boot multi-module scaffold | backend-dev | ✅ DONE | 7 modules |
| BE-002 | CSC API common DTOs | backend-dev | ✅ DONE | All request/response records |
| BE-003 | Global error handling | backend-dev | ✅ DONE | CscErrorResponse, CscException, GlobalExceptionHandler |
| BE-004 | TLS configuration | backend-dev | ✅ DONE | TLS 1.2/1.3, port 8443 |
| BE-005 | Base URI /csc/v2/ routing | backend-dev | ✅ DONE | CscConstants.BASE_PATH |
| BE-006 | clientData parameter support | backend-dev | ✅ DONE | ClientDataUtil |
| BE-007 | OpenAPI 3.0 / Swagger UI | backend-dev | ✅ DONE | springdoc-openapi 2.8.4 |
| BE-008 | info API implementation | backend-dev | ✅ DONE | POST /csc/v2/info |
| BE-009 | Database schema design | backend-dev | ✅ DONE | V1-V9 Flyway, 9 tables |
| BE-010 | JPA entity & repository layer | backend-dev | ✅ DONE | 8 entities + repositories |
| INF-001 | Docker Compose environment | devops-engineer | ✅ DONE | MariaDB 11.4 + MailHog |
| INF-003 | Spring profiles config | devops-engineer | ✅ DONE | local/dev/prod profiles |
| QA-001 | Unit test framework setup | backend-dev | ✅ DONE | JUnit 5 + Mockito; 6 tests |

**M1**: ✅ ACHIEVED

---

## Sprint 2 — COMPLETED (Phase 2: Auth, Week 3-5)

| Task ID | Task | Agent | Status | Notes |
|---------|------|-------|--------|-------|
| AU-001 | Spring Authorization Server setup | auth-specialist | ✅ DONE | AuthorizationServerConfig + JwkSourceConfig |
| AU-002 | OAuth 2.0 scope definitions | auth-specialist | ✅ DONE | 4 CSC scopes |
| AU-003 | oauth2/authorize endpoint | auth-specialist | ✅ DONE | Spring AS + CscAuthorizationRequestConverter |
| AU-004 | PKCE mandatory enforcement | auth-specialist | ✅ DONE | S256 only; 9 tests |
| AU-005 | oauth2/token endpoint | auth-specialist | ✅ DONE | JWT + CscTokenCustomizer |
| AU-006 | oauth2/revoke endpoint | auth-specialist | ✅ DONE | Spring AS built-in |
| AU-007 | oauth2/pushed_authorize (PAR) | auth-specialist | ✅ DONE | DB-backed; 60s TTL; 10 tests |
| AU-008 | Rich Authorization Requests (RAR) | auth-specialist | ✅ DONE | AuthorizationDetailsProcessor; 12 tests |
| AU-009 | auth/login implementation | auth-specialist | ✅ DONE | JWT 발급; 계정 잠금; 8 tests |
| AU-010 | auth/revoke implementation | auth-specialist | ✅ DONE | specific/all token revoke; 4 tests |
| AU-011 | Scope-based access control | auth-specialist | ✅ DONE | AuthSecurityConfig scope→endpoint 매핑 |

**M2**: ✅ ACHIEVED — 44 tests

---

## Sprint 3 — COMPLETED (Phase 3: Credentials, Week 6-8)

| Task ID | Task | Agent | Status | Notes |
|---------|------|-------|--------|-------|
| CR-001 | Software key management | cert-engineer | ✅ DONE | RSA/EC; AES-256-GCM; 9 tests |
| CR-002 | X.509 certificate module | cert-engineer | ✅ DONE | Bouncy Castle 자체서명 CA; 5 tests |
| CR-003 | credentials/list | cert-engineer | ✅ DONE | POST /csc/v2/credentials/list |
| CR-004 | credentials/info | cert-engineer | ✅ DONE | POST /csc/v2/credentials/info |
| CR-005 | credentials/create | cert-engineer | ✅ DONE | credential-creation 스코프 |
| CR-006 | credentials/delete | cert-engineer | ✅ DONE | credential-deletion 스코프 |
| CR-007 | credentials/authorize | cert-engineer | ✅ DONE | PIN+OTP → SAD; 6 tests |
| CR-008 | SAD management | cert-engineer | ✅ DONE | SecureRandom; SHA-256; 5분 TTL; 8 tests |
| CR-009 | credentials/sendOTP | cert-engineer | ✅ DONE | 6자리 OTP; Email/SMS stub |
| INF-004 | Database migration setup | devops-engineer | ✅ DONE | Flyway V11 인덱스 |
| INF-005 | Rate limiting | devops-engineer | ✅ DONE | Bucket4j; 60 req/min; 429 |
| INF-006 | Audit logging | devops-engineer | ✅ DONE | @Async; AuditLogFilter |

**M3**: ✅ ACHIEVED — 82 tests

---

## Sprint 4 — COMPLETED (Phase 4: Signatures, Week 9-17)

| Task ID | Task | Agent | Status | Notes |
|---------|------|-------|--------|-------|
| SG-001 | signatures/signHash | crypto-engineer | ✅ DONE | POST /csc/v2/signatures/signHash; 8 tests |
| SG-002 | Signature algorithm support | crypto-engineer | ✅ DONE | OID→JCA 매핑; 34 tests |
| SG-100 | AdES baseline utility layer | crypto-engineer | ✅ DONE | AdesBaselineBuilder, OidRegistry |
| SG-003 | CAdES implementation | crypto-engineer | ✅ DONE | CMSSignedData + ESSCertIDv2; 4 tests |
| SG-004 | XAdES implementation | crypto-engineer | ✅ DONE | XML-DSIG + Exclusive C14N; XadesKmsProvider; 3 tests |
| SG-005 | PAdES implementation | crypto-engineer | ✅ DONE | PDFBox 3.x + CAdES CMS; 3 tests |
| SG-006 | JAdES implementation | crypto-engineer | ✅ DONE | JWS compact + etsiU; 4 tests |
| SG-007 | signatures/signDoc | crypto-engineer | ✅ DONE | 포맷 라우팅; 15 tests |
| SG-008 | signatures/timestamp | crypto-engineer | ✅ DONE | RFC 3161 TSA; TimestampService |
| SG-009 | Multi-signature support | crypto-engineer | ✅ DONE | numSignatures SAD 소비 내장 |

**M4**: ✅ ACHIEVED — signHash + AdES ASN.1 unit tests pass
**M5**: ✅ ACHIEVED — CAdES + PAdES operational
**M6**: ✅ ACHIEVED — All 4 AdES formats spec-compliant; 105 tests

---

## Sprint 5 — COMPLETED (Phase 5: QA & Production, Week 18-21)

| Task ID | Task | Agent | Status | Notes |
|---------|------|-------|--------|-------|
| QA-004 | Signature module unit tests | qa-tester | ✅ DONE | SignAlgorithmMapper(34) + SignDocService(15) = 49 tests |
| QA-005 | Integration tests (Testcontainers) | qa-tester | ✅ DONE | FlywayMigration(10) + CredentialLifecycle(6) = 16 tests |
| QA-006 | E2E workflow tests | qa-tester | ✅ DONE | 5개 CSC Spec 시나리오 = 10 tests |
| QA-007 | Security testing | qa-tester | ✅ DONE | TLS(3)+Scope(12)+SAD(12)+RateLimit(8)+OTP(9) = 44 tests |

**인프라 추가**:
- `AbstractIntegrationTest.java` (MariaDB 11.4 Testcontainers base class)
- `CscRsspTestApplication.java` (테스트 전용 앱)
- `application-integration-test.yml`
- `app/build.gradle` — Testcontainers 1.20.4 의존성 추가

**알려진 이슈**: ~~`SecurityConfig` 클래스명 충돌~~ → ✅ 해결 (auth.SecurityConfig → auth.AuthSecurityConfig 리네임)

**M7**: ✅ ACHIEVED — **224/224 tests pass (100%)**; Testcontainers integration; E2E scenarios; Security audit

---

## 최종 테스트 현황

| 모듈 | 테스트 클래스 | 테스트 수 | 커버 범위 |
|------|------------|---------|---------|
| app | 9 classes | 76 tests | info, error, E2E, security, integration |
| auth | 5 classes | 43 tests | PKCE, PAR, RAR, login, revoke |
| credentials | 3 classes | 19 tests | authorize, SAD, list |
| cert | 1 class | 8 tests | X.509 발급/revoke |
| hsm | 1 class | 9 tests | RSA/EC keygen, AES-256-GCM |
| signatures | 7 classes | 69 tests | signHash, CAdES/XAdES/PAdES/JAdES, signDoc |
| **합계** | **26 classes** | **224 tests** | |

---

## Blockers

| # | Blocker | Blocking Task | Owner | Status |
|---|---------|--------------|-------|--------|
| ~~1~~ | ~~SecurityConfig 클래스명 충돌~~ | ~~Full @SpringBootTest context~~ | PM | ✅ 해결 |

---

## Recent Decisions

| Date | Decision | Rationale |
|------|----------|-----------|
| 2026-02-28 | CscRsspTestApplication으로 SecurityConfig 충돌 우회 | 동명 클래스 ComponentScan 충돌; 테스트 전용 앱으로 해결 |
| 2026-02-28 | auth.SecurityConfig → auth.AuthSecurityConfig 리네임 | 클래스명 충돌 근본 해결 |
| 2026-03-01 | High 보안 이슈 4건 수정 | signHash/signDoc credential 소유권 검증, Token/SAD 평문 DB 저장 제거, client_secret 외부화 |
| 2026-03-01 | Medium 보안 이슈 6건 수정 | XXE 방어, OTP 브루트포스 방지, 계정 잠금 트리거, PIN 실패 추적, Rate limit 메모리 누수, dev key 폴백 차단 |
| 2026-02-28 | Testcontainers 1.20.4 + MariaDB 11.4 선택 | 실제 DB와 동일 환경 보장 |
| 2026-02-28 | Sprint 5: QA-004~007 완료; 119 tests added; 224 total | M7 달성 |
| 2026-02-28 | Sprint 4: SG-001~009 완료; 105 tests | M4+M5+M6 달성 |
| 2026-02-28 | Sprint 3: CR-001~009 + INF-004~006 완료; 82 tests | M3 달성 |
| 2026-02-28 | Sprint 2: AU-001~011 완료; 44 tests | M2 달성 |
| 2026-02-28 | Sprint 1: BE-001~010 + INF-001,003 + QA-001; 6 tests | M1 달성 |

---

## Milestone Tracking

| Milestone | Target Week | Status | Success Criteria |
|-----------|-------------|--------|-----------------|
| M1 | Week 2 | ✅ ACHIEVED | POST /csc/v2/info; full structure |
| M2 | Week 5 | ✅ ACHIEVED | Auth Code + PKCE → valid access_token |
| M3 | Week 8 | ✅ ACHIEVED | credentials/list → authorize → SAD |
| M4 | Week 10 | ✅ ACHIEVED | signHash works; AdES ASN.1 unit tests pass |
| M5 | Week 14 | ✅ ACHIEVED | CAdES validates; PAdES operational |
| M6 | Week 17 | ✅ ACHIEVED | All 4 AdES formats spec-compliant |
| M7 | Week 21 | ✅ **ACHIEVED** | **224 tests pass; security audit; E2E scenarios** |

---

## 남은 작업 (개선)

| # | 작업 | 우선순위 |
|---|------|---------|
| ~~1~~ | ~~SecurityConfig 클래스명 충돌 해결~~ | ~~P0~~ ✅ 완료 |
| ~~2~~ | ~~High 보안 이슈 4건 수정~~ | ~~P0~~ ✅ 완료 |
| 3 | Quality/Performance/Maintainability 코드 개선 | P1 |
| 4 | INF-002: GitLab CI/CD 파이프라인 | P1 |
| ~~5~~ | ~~Medium 보안 이슈 수정~~ | ~~P1~~ ✅ 완료 |
| 6 | DOC-001~003: OpenAPI 최종화, 배포 가이드, API 테스트 컬렉션 | P2 |

---

Status icons: ⏳ TODO → 🔄 IN_PROGRESS → 🔍 IN_REVIEW → ✅ DONE / ❌ FAILED
