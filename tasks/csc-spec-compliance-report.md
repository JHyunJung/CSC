# CSC API V2.2 표준 규격 준수 분석 보고서

**분석일**: 2026-03-01
**대상 스펙**: Cloud Signature Consortium API V2.2.0.0
**프로젝트**: CSC RSSP Server

---

## 종합 요약

| 심각도 | 건수 | 비고 |
|--------|------|------|
| **Critical** | 10 | 상호운용성 불가 — 즉시 수정 필수 |
| **High** | 24 | 스펙 위반 — 릴리스 전 수정 필요 |
| **Medium** | 22 | 불완전 구현 — 개선 권장 |
| **Low** | 8 | 사소한 이슈 |
| **준수 (O)** | 60+ | 올바르게 구현됨 |

---

## 1. info API (Section 11.1)

### Critical

| ID | 내용 |
|----|------|
| INFO-C1 | `signature_formats`가 `List<String>`으로 구현됨. 스펙은 `{formats, envelope_properties, allowMix}` JSON Object 요구 |
| INFO-C2 | `supportedHashTypes` REQUIRED 필드 누락 (SHA-256/384/512 OID 배열) |

### High

| ID | 내용 |
|----|------|
| INFO-H1 | `oauth2` 필드가 String이 아닌 Object로 구현됨. 스펙: 단순 URI 문자열 |
| INFO-H2 | `oauth2`와 `oauth2Issuer`가 동시에 반환됨. 스펙: "exactly one SHALL be present" |

### Medium

| ID | 내용 |
|----|------|
| INFO-M1 | `documentTypes` 값이 MIME 타입(`application/pdf`). 스펙은 `sod`/`sfd` 사용 |
| INFO-M2 | `validationInfo` OPTIONAL 필드 DTO에 없음 |
| INFO-M3 | `lang` 입력 파라미터 처리 미구현 (스펙: SHALL) |
| INFO-M4 | `name`/`description` 255자 제한 미검증 |

---

## 2. auth/login (Section 11.2)

### Critical

| ID | 내용 |
|----|------|
| AUTH-C1 | `refresh_token` 입력 파라미터(re-authentication) 미구현. 스펙: REQUIRED Conditional |

### High

| ID | 내용 |
|----|------|
| AUTH-H1 | `rememberMe`가 `@RequestParam`으로 수신됨. 스펙: JSON body 필드 |
| AUTH-H2 | 인증 실패 시 에러 코드 `invalid_token` 사용. 스펙: `authentication_error` (HTTP 400) |
| AUTH-H3 | 잘못된 Basic auth 형식 시 HTTP 401 반환. 스펙: HTTP 400 |

### Medium

| ID | 내용 |
|----|------|
| AUTH-M1 | `clientData` 입력 파라미터 미구현 |
| AUTH-M2 | `rememberMe=false`에서도 `refresh_token` 항상 반환됨 |

---

## 3. auth/revoke (Section 11.3)

### Critical

| ID | 내용 |
|----|------|
| AUTH-C2 | `token` 파라미터가 `required=false`로 구현됨. 스펙: REQUIRED |
| AUTH-C3 | 파라미터를 `@RequestParam`으로 수신. 스펙: JSON body (`Content-Type: application/json`) |

### High

| ID | 내용 |
|----|------|
| AUTH-H4 | `token_type_hint` 파라미터 미구현 |
| AUTH-H5 | 유효하지 않은 토큰에 대해 에러 미반환 (silent no-op). 스펙: HTTP 400 |
| AUTH-H6 | `refresh_token` 취소 시 연관 `access_token` 연쇄 취소 미구현 |

---

## 4. credentials/create (Section 11.4)

### Critical

| ID | 내용 |
|----|------|
| CRED-C1 | 요청 구조가 flat 필드(`keyAlgo`, `keyLen`). 스펙: `credentialCreationRequest` 래퍼 객체 + `certificatePolicy` REQUIRED |
| CRED-C2 | 응답이 `credentialID`만 반환. 스펙: 전체 `credentialInfo` 객체 반환 |

---

## 5. credentials/delete (Section 11.5)

### High

| ID | 내용 |
|----|------|
| CRED-H1 | HTTP 200 반환. 스펙: 204 No Content |
| CRED-H2 | `credentialDeletionRequest` 래퍼 객체 미사용 (flat 필드) |
| CRED-H3 | `revoke` boolean 필드 누락 |
| CRED-H4 | `revocationReason` 타입 String. 스펙: Integer (CRL reason code) |

---

## 6. credentials/list (Section 11.6)

### High

| ID | 내용 |
|----|------|
| CRED-H5 | `certificates` 기본값 `"none"`. 스펙: `"single"` |

### Medium

| ID | 내용 |
|----|------|
| CRED-M1 | `onlyValid` 입/출력 필드 누락 |
| CRED-M2 | `lang` 입력 필드 누락 |

---

## 7. credentials/info (Section 11.7)

### High

| ID | 내용 |
|----|------|
| CRED-H6 | `cert/qcStatements` REQUIRED 필드 누락 |

### Medium

| ID | 내용 |
|----|------|
| CRED-M3 | `SCAL` 필드 누락 (OPTIONAL "1"\|"2") |
| CRED-M4 | `cert/policy` 필드 누락 |

---

## 8. credentials/authorize (Section 11.8)

### Critical

| ID | 내용 |
|----|------|
| CRED-C3 | `authData` 구조 불일치. 코드: flat `PIN`/`OTP` 필드. 스펙: `[{id:"PIN",value:"..."},{id:"OTP",value:"..."}]` 배열 |
| CRED-C4 | 필드명 `hash` → 스펙: `hashes` (복수형) |

### High

| ID | 내용 |
|----|------|
| CRED-H7 | `numSignatures` REQUIRED인데 null 시 기본값 1로 처리 |
| CRED-H8 | `numSignatures > multisign` 검증 미구현 |
| CRED-H9 | 에러 코드 `invalid_pin`/`invalid_otp` 사용. 스펙: `invalid_authentication_data` |
| CRED-H10 | 인증 실패 시 HTTP 401 반환. 스펙: HTTP 400 |

### Medium

| ID | 내용 |
|----|------|
| CRED-M5 | 응답에 `expiresIn` 필드 누락 (SAD 수명 안내) |
| CRED-M6 | HTTP 202 (OOB 인증 대기) 미지원 |

---

## 9. credentials/sendOTP (Section 11.12)

### High

| ID | 내용 |
|----|------|
| CRED-H11 | HTTP 200 반환. 스펙: 204 No Content |

### Medium

| ID | 내용 |
|----|------|
| CRED-M7 | "OTP locked" 에러 케이스 미구현 |

---

## 10. signatures/signHash (Section 11.13)

### Critical

| ID | 내용 |
|----|------|
| SIG-C1 | `@JsonProperty("hash")` → 스펙 필드명: `hashes` (복수형). 스펙 준수 클라이언트 통신 불가 |

### High

| ID | 내용 |
|----|------|
| SIG-H1 | 비동기 서명(`operationMode="A"`) 미구현 |

### Medium

| ID | 내용 |
|----|------|
| SIG-M1 | `responseID`가 동기 모드에서도 반환됨. 스펙: 비동기 모드에서만 |
| SIG-M2 | `service` 스코프 + SAD 조합이 허용되지 않음 (`credential` 스코프만 허용) |
| SIG-M3 | `hashAlgorithmOID`가 항상 `@NotBlank`. 스펙: `signAlgo`가 해시를 암시하면 생략 가능 |
| SIG-M4 | `validity_period`, `response_uri` 필드 미구현 |

---

## 11. signatures/signDoc (Section 11.14)

### Critical

| ID | 내용 |
|----|------|
| SIG-C2 | `documentDigests` 입력 파라미터 전체 미구현. 스펙: `documents`와 함께 두 가지 입력 모드 지원 필수 |
| SIG-C3 | JSON 필드명 불일치 — `signatureFormat`(camelCase) → 스펙: `signature_format`(snake_case), `signedEnvelopeProperty` → 스펙: `signed_envelope_property` |

### High

| ID | 내용 |
|----|------|
| SIG-H2 | 응답 필드명 대소문자 불일치 — `documentWithSignature` → 스펙: `DocumentWithSignature` (PascalCase) |
| SIG-H3 | `credentialID`/`signatureQualifier` 상호 배타 검증 미구현 |
| SIG-H4 | `documentType`, `signed_props` 필드 누락 |

### Medium

| ID | 내용 |
|----|------|
| SIG-M5 | `validationInfo` 타입 `List` → 스펙: 단일 JSON Object |
| SIG-M6 | 비표준 필드 `endEntityCertificate`, `certificateChain` 존재 |

---

## 12. signatures/timestamp (Section 11.16)

### High

| ID | 내용 |
|----|------|
| SIG-H5 | `@JsonProperty("hashAlgorithmOID")` → 스펙: `hashAlgo` |

### Medium

| ID | 내용 |
|----|------|
| SIG-M7 | `nonce` 파라미터 미구현 |

---

## 13. AdES 서명 포맷

### High

| ID | 내용 |
|----|------|
| ADES-H1 | JAdES: `etsiU`가 protected header에 위치. 스펙(ETSI TS 119 182-1): unprotected header 필요 → JWS JSON Serialization 사용해야 함 |

### Medium

| ID | 내용 |
|----|------|
| ADES-M1 | JAdES: `crit` 배열에 `etsiU` 내부 속성(`sigT`, `x5ts`) 포함 — 부적절 |
| ADES-M2 | PAdES: `signed_envelope_property` 다양한 옵션 미처리 |

---

## 14. 에러 처리 (Section 10)

### High

| ID | 내용 |
|----|------|
| ERR-H1 | HTTP 503 (Service Unavailable) 핸들러 없음. 스펙 Table 2: 필수 |
| ERR-H2 | SAD 에러에 비표준 코드(`invalid_SAD`, `SAD_expired`) 사용. 스펙: `invalid_request` + HTTP 400 |
| ERR-H3 | `invalid_hash` 에러 코드(HTTP 403) 미구현 |

### Medium

| ID | 내용 |
|----|------|
| ERR-M1 | `unsupported_response_type` 에러 코드 미정의 |
| ERR-M2 | `expired_token` 에러 코드 미정의 (`invalid_token`으로 대체됨) |

### Low

| ID | 내용 |
|----|------|
| ERR-L1 | `RateLimitFilter`에서 `"too_many_requests"` 사용, `CscErrorResponse.RATE_LIMITED`는 `"rate_limited"` — 불일치 |

---

## 15. 보안 및 일반 규격

### 모두 준수 (O)

| 항목 | 상태 |
|------|------|
| Base URI `/csc/v2/` | O |
| 모든 엔드포인트 HTTP POST | O |
| TLS 1.2/1.3, AEAD 전용 | O |
| PKCE S256 강제 (plain 거부) | O |
| `Cache-Control: no-store` 토큰 응답 | O |
| Access token TTL ≤ 1시간 | O |
| BCrypt(cost=12) PIN 해싱 | O |
| SecureRandom 전용 (java.util.Random 미사용) | O |
| 감사 로깅 (비동기) | O |
| Rate limiting (429 + CSC 에러 형식) | O |
| 알고리즘 OID (ETSI TS 119 312 준수) | O |
| 클라이언트 스코프 인가 | O |
| SQL Injection 방지 (JPA) | O |
| 에러 응답 형식 `{error, error_description}` | O |

---

## 16. 미구현 엔드포인트

| 엔드포인트 | 상태 | 비고 |
|-----------|------|------|
| `credentials/authorizeCheck` (11.9) | 미구현 | 비동기 인증 확인용 |
| `credentials/getChallenge` (11.10) | 미구현 | Challenge-Response 인증용 |
| `credentials/extendTransaction` (11.11) | 미구현 | 다중 서명 트랜잭션 |
| `signatures/signPolling` (11.15) | 미구현 | 비동기 서명 결과 폴링 |

---

## 17. 우선 수정 로드맵

### P0 — 즉시 수정 (상호운용성 차단)

1. **JSON 필드명 수정**: `hash`→`hashes`, `signature_format`→snake_case, `DocumentWithSignature`→PascalCase, `hashAlgo` 등
2. **info 응답**: `signature_formats`를 Object 구조로, `supportedHashTypes` 추가
3. **credentials/authorize**: `authData` 배열 구조 채택
4. **auth/login, auth/revoke**: `@RequestParam` → `@RequestBody` JSON

### P1 — 릴리스 전 수정

5. **HTTP 상태 코드**: delete→204, sendOTP→204
6. **에러 코드 정리**: `authentication_error`, `invalid_authentication_data`, `invalid_request`(SAD용)
7. **credentials/create, delete**: 요청 래퍼 객체 구조 채택
8. **JAdES**: JWS JSON Serialization 전환 (`etsiU` unprotected header)
9. **oauth2/oauth2Issuer**: 하나만 선택하여 반환

### P2 — 향후 개선

10. `documentDigests` 입력 모드 구현
11. 비동기 서명 모드 (`operationMode="A"`) + `signPolling`
12. `credentials/extendTransaction` 구현
13. `SCAL`, `qcStatements`, `policy` 필드 추가
14. HTTP 503 핸들러 추가
