# CSC API V2.2 RSSP Server — 스펙 준수 분석 보고서

**분석일**: 2026-03-18
**스펙 버전**: CSC API V2.2.0.0 (2025-11-04)
**프로젝트 상태**: Phase 5 완료, M7 달성, 56/59 태스크 완료

## Context

CSC API V2.2.0.0 스펙(109페이지) 대비 현재 구현의 전체 기능 정상 작동 여부 및 스펙 준수 상태를 분석. 56/59 태스크 완료, M7 마일스톤 달성, 224개 테스트 중 222개 통과 (2개는 Docker 미실행으로 인한 Testcontainers 실패).

---

## 1. 엔드포인트 구현 현황

### 구현 완료 (13/17 — 76%)

| # | Spec Section | Endpoint | 상태 |
|---|---|---|---|
| 1 | 11.1 | `POST /csc/v2/info` | ✅ MANDATORY, 구현 완료 |
| 2 | 11.2 | `POST /csc/v2/auth/login` | ✅ |
| 3 | 11.3 | `POST /csc/v2/auth/revoke` | ✅ |
| 4 | 11.4 | `POST /csc/v2/credentials/create` | ✅ |
| 5 | 11.5 | `POST /csc/v2/credentials/delete` | ✅ |
| 6 | 11.6 | `POST /csc/v2/credentials/list` | ✅ |
| 7 | 11.7 | `POST /csc/v2/credentials/info` | ✅ |
| 8 | 11.8 | `POST /csc/v2/credentials/authorize` | ✅ |
| 9 | 11.12 | `POST /csc/v2/credentials/sendOTP` | ✅ |
| 10 | 11.13 | `POST /csc/v2/signatures/signHash` | ✅ |
| 11 | 11.14 | `POST /csc/v2/signatures/signDoc` | ✅ |
| 12 | 11.16 | `POST /csc/v2/signatures/timestamp` | ✅ |
| 13 | 8.2.3 | `POST /csc/v2/oauth2/pushed_authorize` | ✅ (PAR, RFC 9126) |

### OAuth 2.0 (Spring Authorization Server)
- `oauth2/authorize` ✅ — Authorization Code + PKCE (S256 필수)
- `oauth2/token` ✅ — Auth Code, Client Credentials, Refresh Token
- `oauth2/revoke` ✅ — RFC 7009
- RAR (RFC 9396) ✅

### 미구현 (4개 — 모두 OPTIONAL, Action Plan P2)

| Spec Section | Endpoint | 미구현 사유 |
|---|---|---|
| 11.9 | `credentials/authorizeCheck` | SCAL2 out-of-band 폴링 — v1은 SCAL1 only |
| 11.10 | `credentials/getChallenge` | ChallengeResponse 인증 타입 — v1 미지원 |
| 11.11 | `credentials/extendTransaction` | multi-sig SAD 갱신 — v1은 단일 SAD로 충분 |
| 11.15 | `signatures/signPolling` | 비동기 모드 "A" — v1은 동기 모드 only |

**참고**: 스펙 Table 4 (p42)에서 `info`만 MANDATORY, 나머지는 모두 OPTIONAL. 4개 미구현 엔드포인트는 스펙 위반이 아님.

---

## 2. 스펙 준수 갭 분석 (Severity 순)

### MEDIUM (3건)

#### GAP-1: `info` 응답 — `supportedHashTypes` 필드명/타입 불일치
- **스펙** (p45): `supportedHashTypes` — `Array of String` (OID 문자열 배열)
- **현재**: `hashAlgorithms` — `List<HashType>` (구조화 객체 배열)
- **파일**: `InfoResponse.java`, `InfoService.java`, `CscConstants.java`

#### GAP-2: `info` 응답 — `envelope_properties` 구조 불일치
- **스펙** (p46): Array of Arrays — 각 inner array는 `formats` 배열의 해당 포맷에 대한 envelope 속성
- **스펙 예시** (p47): `[["Detached","Attached","Parallel"], ["Enveloped","Enveloping","Detached"], ["Certification","Revision"]]`
- **현재**: 단일 flat `List<String>` `["attached","detached","enveloped","enveloping"]`
- **파일**: `InfoResponse.java`, `CscConstants.java`

#### GAP-3: `credentials/info` — `cert/qcStatements` 타입 불일치
- **스펙** (p63): `Array of Strings` (OID 배열, 예: `["0.4.0.1862.1.1", "0.4.0.1862.1.4"]`)
- **현재**: `QcStatements` 구조화 record (`qcCompliance`, `qcSSCD`, `qcType` 등)
- **현재 사용값**: `null` (v1에서 QC 미지원이지만 타입 정의가 V2.0 스타일)
- **파일**: `CredentialInfo.java`

### LOW (6건)

#### GAP-4: `info` 응답 — `supportsRar` 필드 누락
- 스펙 OPTIONAL이나, RAR 기능 구현되어 있으므로 `true` 로 광고해야 함

#### GAP-5: `signDoc` 응답 — `SignatureObject` 대소문자
- **스펙** (p88): `"SignatureObject"` (대문자 S)
- **현재**: `@JsonProperty("signatureObject")` (소문자 s)

#### GAP-6: `signDoc` 요청 — top-level `hashAlgorithmOID`, `returnValidationInfo` 누락
- 스펙 p86: top-level REQUIRED Conditional 필드
- 현재: `hashAlgorithmOID`는 각 `DocumentDigestEntry` 내에만 존재

#### GAP-7: `signHash` 요청 — `validity_period`, `response_uri` 필드 누락
- 비동기 모드 전용이므로 기능적 영향 없음

#### GAP-8: `credentials/list` 응답 — `onlyValid` 출력 필드 누락
- 스펙 p57: 입력에 `onlyValid=true`이면 응답에도 `onlyValid: true` 반환 필요

#### GAP-9: 에러 코드 — `expired_token` 미구분
- 현재 만료 토큰을 `invalid_token`으로 처리
- 스펙 Table 3 (p42): `expired_token`은 별도 에러 코드

---

## 3. 정상 작동 확인 항목 (스펙 준수 OK)

### 핵심 프로토콜
- ✅ HTTP POST + JSON (Content-Type: application/json)
- ✅ Base URI: `/csc/v2/` (스펙 7.2)
- ✅ TLS 1.2/1.3 (스펙 7.3 SHOULD)
- ✅ SSL 미구현 (스펙 SHALL NOT)
- ✅ clientData 파라미터 지원 (스펙 7.5)
- ✅ 에러 형식: `{"error": "...", "error_description": "..."}` (스펙 10.1)

### 인증/인가 (스펙 Section 8)
- ✅ OAuth 2.0 Authorization Code + PKCE (S256 필수, plain 거부)
- ✅ Client Credentials grant
- ✅ Refresh Token grant
- ✅ Implicit grant 미구현 (스펙 SHALL NOT)
- ✅ 4개 스코프: service, credential, credential-creation, credential-deletion
- ✅ PAR (RFC 9126) + RAR (RFC 9396)
- ✅ auth/login: HTTP Basic → JWT 발급, rememberMe, refresh_token 순환
- ✅ auth/revoke: Bearer 인증, cascade revoke (refresh → access 연쇄 무효화)
- ✅ 스코프 기반 접근 제어 (credential 스코프 → credentials/info + signHash 접근)

### Credential 관리
- ✅ credentials/create: `credentialCreationRequest` 래퍼 구조 (V2.2)
- ✅ credentials/delete: `credentialDeletionRequest` 래퍼 구조, revocationReason
- ✅ credentials/list: credentialIDs + optional credentialInfos
- ✅ credentials/info: key/cert/auth 하위 객체 구조 일치
- ✅ credentials/authorize: `authData` 배열 (V2.2), numSignatures 검증
- ✅ credentials/sendOTP: 204 No Content 응답

### 서명 작업
- ✅ signHash: `hashes` (배열, V2.2), signAlgo + signAlgoParams, SAD 필수 검증
- ✅ signDoc: documents/documentDigests 상호 배제, 포맷 라우팅
- ✅ 4개 AdES 포맷: CAdES, XAdES, PAdES, JAdES (Bouncy Castle 직접 구현)
- ✅ AdES 기본선: AdES-B-B, AdES-B-T 지원
- ✅ timestamp: RFC 3161 내부 TSA
- ✅ 서명 알고리즘 6종: SHA256/384/512withRSA, SHA256/384withECDSA, RSA-PSS

### 보안
- ✅ AES-256-GCM 개인키 암호화
- ✅ SHA-256 토큰/SAD/OTP 해시 (평문 미저장)
- ✅ PIN 브루트포스 방지: 5회 시도 → 15분 잠금
- ✅ OTP 브루트포스 방지: 3회 시도 → OTP 무효화
- ✅ Rate limiting: Bucket4j, 60 req/min, 429 응답
- ✅ Credential 소유권 검증 (수평 권한 상승 방지)
- ✅ 감사 로깅: @Async, 민감 데이터 미기록

---

## 4. 빌드 및 테스트 현황

| 항목 | 상태 |
|---|---|
| 컴파일 | ✅ 성공 (전체 7개 모듈) |
| 단위 테스트 | ✅ 60/62 통과 (app 모듈) |
| 실패 테스트 | ❌ 2개 — Docker 미실행으로 Testcontainers 연결 실패 |
| 실패 원인 | `CredentialLifecycleIntegrationTest`, `FlywayMigrationIntegrationTest` — MariaDB 컨테이너 필요 |
| 전체 테스트 | 222/224 통과 |

**Docker 없이 빌드**: `./gradlew build -x :app:test` 또는 통합 테스트 태그 분리 필요.

---

## 5. 종합 평가

| 항목 | 점수 | 설명 |
|---|---|---|
| 엔드포인트 커버리지 | **76%** (13/17) | 미구현 4개는 모두 OPTIONAL, P2 |
| DTO 필드 정확성 | **~92%** | MEDIUM 갭 3건, LOW 갭 6건 |
| 에러 처리 | **~95%** | 형식 정확, `expired_token` 1건 누락 |
| 보안 준수 | **~98%** | TLS, PKCE, 암호화, 브루트포스 방지 모두 충족 |
| **전체 V2.2 준수율** | **~90%** | 구현 범위 내에서의 준수율 |

### 결론

P0/P1 기능은 모두 구현 완료되어 **CSC V2.2 RSSP로서 핵심 워크플로우가 동작 가능한 상태**입니다. 3건의 MEDIUM 갭(info 응답 필드 2건, qcStatements 타입 1건)은 클라이언트 호환성에 영향을 줄 수 있으므로 수정이 권장됩니다. 4개 미구현 엔드포인트는 스펙상 모두 OPTIONAL이며 v2 로드맵에 포함되어 있습니다.
