# CSC RSSP Server 프로젝트 가이드

> CSC(Cloud Signature Consortium)를 전혀 모르는 Java Spring Boot 개발자를 위한 프로젝트 이해 문서

---

## 1. CSC란 무엇인가?

### 1.1 한 줄 요약

**CSC(Cloud Signature Consortium) API**는 "클라우드에서 전자서명을 수행하기 위한 표준 REST API 규격"입니다.

### 1.2 왜 필요한가?

전통적인 전자서명은 **사용자의 PC에 인증서와 개인키를 저장**해야 했습니다(예: 공인인증서 USB). CSC API는 이 개인키를 **원격 서버(RSSP)**에 안전하게 보관하고, 사용자가 **PIN + OTP 인증** 후 서버가 대신 서명해주는 구조입니다.

```
[기존 방식]                          [CSC 방식]
사용자 PC에 개인키 저장              서버(RSSP)에 개인키 보관
→ USB 분실 시 키 유출               → AES-256-GCM 암호화 저장
→ 브라우저/앱 전용                   → REST API로 어디서든 서명
→ 국가별 규격 상이                   → 유럽 eIDAS 기반 글로벌 표준
```

### 1.3 핵심 용어 정리

| 용어 | 설명 | Spring Boot 관점 |
|------|------|-----------------|
| **RSSP** | Remote Signing Service Provider. 이 프로젝트 자체 | Spring Boot 앱 |
| **Credential** | 키쌍(개인키+공개키) + X.509 인증서의 묶음 | JPA Entity (`Credential`) |
| **SAD** | Signature Activation Data. 서명 권한 토큰 (300초 유효) | 일회용 토큰, `SadToken` Entity |
| **signHash** | 미리 계산된 해시값에 서명 | REST 엔드포인트 |
| **signDoc** | 문서 자체를 받아서 AdES 형식으로 서명 | REST 엔드포인트 |
| **AdES** | Advanced Electronic Signature. 유럽 표준 전자서명 형식 | CAdES/XAdES/PAdES/JAdES |
| **SCAL** | Sole Control Assurance Level. 사용자가 키를 통제하는 수준 | v1은 SCAL1(PIN+OTP) |
| **OID** | Object Identifier. 알고리즘을 식별하는 국제 표준 번호 | 예: `1.2.840.113549.1.1.11` = SHA256withRSA |

---

## 2. 프로젝트 구조

### 2.1 모듈 구성

```
csc/
├── app/              ← Spring Boot 메인 애플리케이션 (진입점)
│   ├── src/main/java/com/csc/rssp/
│   │   ├── CscRsspApplication.java    ← main() 메서드
│   │   ├── config/                    ← 보안, 필터, 속성 설정
│   │   ├── controller/                ← InfoController
│   │   ├── filter/                    ← RateLimitFilter, AuditLogFilter
│   │   └── info/                      ← InfoService
│   └── src/main/resources/
│       ├── application.yml            ← 전체 설정
│       └── db/migration/              ← Flyway 마이그레이션 (V1~V13)
│
├── common/           ← 모든 모듈이 공유하는 코드
│   └── src/main/java/com/csc/rssp/common/
│       ├── constants/CscConstants.java ← 스펙 상수 (OID, 포맷 코드 등)
│       ├── dto/                        ← 요청/응답 DTO (Java record)
│       ├── entity/                     ← JPA 엔티티 (User, Credential 등)
│       ├── error/                      ← CscException, GlobalExceptionHandler
│       ├── repository/                 ← Spring Data JPA 레포지토리
│       └── service/                    ← 공통 서비스 (CredentialAccessValidator)
│
├── auth/             ← OAuth 2.0 인증/인가 모듈
│   └── src/main/java/com/csc/rssp/auth/
│       ├── config/                     ← AuthorizationServerConfig, AuthSecurityConfig
│       ├── controller/                 ← AuthLoginController, AuthRevokeController, PAR
│       └── service/                    ← AuthLoginService, PushedAuthorizationService
│
├── credentials/      ← 크리덴셜 관리 모듈
│   └── src/main/java/com/csc/rssp/credentials/
│       ├── controller/                 ← 6개 컨트롤러 (list/info/authorize/sendOTP/create/delete)
│       └── service/                    ← 핵심 비즈니스 로직 (SAD, OTP, PIN 검증)
│
├── signatures/       ← 전자서명 모듈
│   └── src/main/java/com/csc/rssp/signatures/
│       ├── ades/                       ← CAdES/XAdES/PAdES/JAdES 빌더
│       ├── algorithm/                  ← OID ↔ JCA 알고리즘 매핑
│       ├── controller/                 ← SignHashController, SignDocController
│       └── service/                    ← SignHashService, SignDocService
│
├── cert/             ← X.509 인증서 생성 (Bouncy Castle)
│   └── src/main/java/com/csc/rssp/cert/
│       └── SelfSignedCertificateService ← 자체서명 인증서 발급
│
└── hsm/              ← 키 관리 (개인키 암호화/서명)
    └── src/main/java/com/csc/rssp/hsm/
        └── SoftwareKeyManagementService ← AES-256-GCM 키 암호화, RSA/EC 서명
```

### 2.2 모듈 의존성 관계

```
        ┌──────────┐
        │   app    │  ← Spring Boot 앱 (모든 모듈 통합)
        └────┬─────┘
             │ depends on
    ┌────────┼────────┬──────────┐
    ▼        ▼        ▼          ▼
┌──────┐ ┌──────┐ ┌──────────┐ ┌──────┐
│ auth │ │creds │ │signatures│ │ cert │
└──┬───┘ └──┬───┘ └────┬─────┘ └──┬───┘
   │        │          │          │
   │        ├──→ hsm ──┤          │
   │        ├──→ cert ─┘          │
   │        │                     │
   └────────┴──── common ────────┘
```

> **common**은 모든 모듈이 의존하는 기반 모듈이고, **app**은 모든 모듈을 조립하는 최종 모듈입니다.

---

## 3. 코드 진입점

### 3.1 애플리케이션 시작점

**파일**: `app/src/main/java/com/csc/rssp/CscRsspApplication.java`

```java
@SpringBootApplication(scanBasePackages = "com.csc.rssp")
@ConfigurationPropertiesScan
public class CscRsspApplication {
    static {
        // Bouncy Castle 보안 프로바이더를 JVM 최우선으로 등록
        Security.insertProviderAt(new BouncyCastleProvider(), 1);
    }
    public static void main(String[] args) {
        SpringApplication.run(CscRsspApplication.class, args);
    }
}
```

- `scanBasePackages = "com.csc.rssp"` — 모든 모듈의 빈을 스캔
- `static` 블록 — Bouncy Castle을 JCE 프로바이더로 등록 (Spring 컨텍스트 이전에 실행)

### 3.2 REST 엔드포인트 진입점

모든 API는 `/csc/v2/` 경로 아래에 있습니다. **CSC 스펙은 모든 엔드포인트가 POST**입니다.

#### 인증 없이 접근 가능한 엔드포인트

| 엔드포인트 | 컨트롤러 | 설명 |
|-----------|---------|------|
| `POST /csc/v2/info` | `InfoController` | RSSP 서버 기능 정보 조회 |
| `POST /csc/v2/auth/login` | `AuthLoginController` | HTTP Basic Auth로 로그인, JWT 발급 |
| `POST /csc/v2/oauth2/pushed_authorize` | `PushedAuthorizationController` | PAR 요청 (클라이언트 인증) |

#### JWT Bearer 토큰 필요 (scope별)

| 엔드포인트 | 필요 scope | 컨트롤러 | 설명 |
|-----------|-----------|---------|------|
| `POST /credentials/list` | `service` | `CredentialListController` | 내 크리덴셜 목록 |
| `POST /credentials/info` | `service`/`credential` | `CredentialInfoController` | 크리덴셜 상세 정보 |
| `POST /credentials/authorize` | (인증됨) | `CredentialAuthorizeController` | PIN+OTP 검증 → SAD 발급 |
| `POST /credentials/sendOTP` | (인증됨) | `SendOtpController` | OTP 이메일 발송 |
| `POST /credentials/create` | `credential-creation` | `CredentialCreateController` | 크리덴셜 생성 |
| `POST /credentials/delete` | `credential-deletion` | `CredentialDeleteController` | 크리덴셜 삭제 |
| `POST /signatures/signHash` | `credential` | `SignHashController` | 해시 서명 |
| `POST /signatures/signDoc` | `credential` | `SignDocController` | 문서 서명 |
| `POST /auth/revoke` | (인증됨) | `AuthRevokeController` | 토큰 폐기 |

### 3.3 설정 진입점

| 파일 | 역할 |
|------|------|
| `app/.../config/AppSecurityConfig.java` | Swagger/Actuator 보안 설정 |
| `auth/.../config/AuthorizationServerConfig.java` | OAuth 2.0 AS 설정 (PKCE, 클라이언트, 토큰) |
| `auth/.../config/AuthSecurityConfig.java` | API 엔드포인트별 scope 접근 제어 |
| `app/.../config/FilterConfig.java` | RateLimitFilter, AuditLogFilter 등록 |
| `app/src/main/resources/application.yml` | DB, TLS, OAuth, 메일 등 전체 설정 |

### 3.4 DB 스키마 진입점

Flyway 마이그레이션 파일: `app/src/main/resources/db/migration/V1__*.sql` ~ `V13__*.sql`

주요 테이블:
- `users` — 사용자 계정
- `credentials` — 크리덴셜 (키+인증서 바인딩)
- `certificates` — X.509 인증서 체인
- `key_store` — 암호화된 개인키
- `tokens` — 발급된 JWT 토큰 (폐기 추적)
- `sad_tokens` — SAD 토큰
- `otp_records` — OTP 기록
- `audit_log` — 감사 로그

---

## 4. 핵심 흐름도

### 4.1 전체 서명 흐름 (End-to-End)

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        CSC 전자서명 전체 흐름                                │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  1. 로그인                                                                  │
│  ┌─────────┐   POST /auth/login       ┌─────────────┐                      │
│  │ 클라이언트│ ──── Basic Auth ────────→│AuthLoginSvc │                      │
│  │         │ ←── access_token ────────│             │                      │
│  └────┬────┘                           └─────────────┘                      │
│       │                                                                     │
│  2. 크리덴셜 생성 (최초 1회)                                                  │
│       │    POST /credentials/create                                         │
│       │───── {keyAlgo, PIN} ──────────→ CredentialCreateService              │
│       │                                 ├── KeyManagementService.generateKey │
│       │                                 ├── CertificateService.issueCert    │
│       │←── credentialID ──────────────  └── CredentialRepository.save       │
│       │                                                                     │
│  3. OTP 요청                                                                │
│       │    POST /credentials/sendOTP                                        │
│       │───── {credentialID} ──────────→ OtpService.sendOtp()                │
│       │                                 └── 이메일로 6자리 OTP 발송           │
│       │                                                                     │
│  4. 크리덴셜 인증 (SAD 발급)                                                 │
│       │    POST /credentials/authorize                                      │
│       │───── {credentialID,            CredentialAuthorizeService            │
│       │       authData: [PIN, OTP],    ├── validatePin() ← BCrypt 비교      │
│       │       numSignatures: 3} ─────→ ├── validateOtp() ← SHA-256 비교     │
│       │                                └── SadService.issueSad()            │
│       │←── {SAD, expiresIn: 300} ────     └── 300초 유효, 서명 3회 가능      │
│       │                                                                     │
│  5a. 해시 서명 (signHash)                                                    │
│       │    POST /signatures/signHash                                        │
│       │───── {credentialID, SAD,       SignHashService                       │
│       │       hashes: [...],           ├── SadValidator.validateAndConsume() │
│       │       signAlgo: "OID"} ──────→ ├── KeyMgmtSvc.sign(hash, algo)     │
│       │                                └── 각 hash마다 RSA/EC 서명 수행      │
│       │←── {signatures: [...]} ──────                                       │
│       │                                                                     │
│  5b. 문서 서명 (signDoc) — signHash 대안                                     │
│       │    POST /signatures/signDoc                                         │
│       │───── {credentialID, SAD,       SignDocService                        │
│       │       documents: [{            ├── SadValidator.validateAndConsume() │
│       │         document: "base64",    ├── selectBuilder(format) ──────┐    │
│       │         signature_format:"P"   │                               │    │
│       │       }]} ───────────────────→ │  ┌─────────────────────────┐  │    │
│       │                                │  │ CAdES (C) → CMS/PKCS#7 │  │    │
│       │                                │  │ XAdES (X) → XML-DSig   │  │    │
│       │                                │  │ PAdES (P) → PDF 서명   │←─┘    │
│       │←── {documents: [{             │  │ JAdES (J) → JWS JSON   │       │
│       │       document:"서명된base64"  │  └─────────────────────────┘       │
│       │     }]} ─────────────────────  │                                    │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 4.2 요청 처리 흐름 (Request Pipeline)

```
HTTP 요청 (HTTPS 8443)
   │
   ▼
┌──────────────────┐
│  TLS 1.2+ 복호화  │  ← application.yml의 SSL 설정
└────────┬─────────┘
         ▼
┌──────────────────┐
│ RateLimitFilter  │  ← IP별 분당 60회 제한 (Bucket4j)
│ (Order: 1)       │  → 초과 시 HTTP 429 + CSC 에러 JSON
└────────┬─────────┘
         ▼
┌──────────────────┐
│ AuditLogFilter   │  ← 모든 /csc/v2/** 요청 기록 (audit_log 테이블)
│ (Order: 2)       │
└────────┬─────────┘
         ▼
┌──────────────────────────────────────────────┐
│ Spring Security FilterChain                   │
│ ┌──────────────────┐  ┌────────────────────┐ │
│ │ Order 1:         │  │ Order 2:           │ │
│ │ AuthServer       │  │ ResourceServer     │ │
│ │ (OAuth2 AS)      │  │ (JWT 검증 +        │ │
│ │ /oauth2/**       │  │  scope 검사)       │ │
│ └──────────────────┘  └────────────────────┘ │
└────────┬─────────────────────────────────────┘
         ▼
┌──────────────────┐
│   Controller     │  ← 요청 바인딩, 기본 검증
│ (@RestController)│
└────────┬─────────┘
         ▼
┌──────────────────┐
│    Service       │  ← 비즈니스 로직 수행
│  (@Service)      │
└────────┬─────────┘
         ▼
┌──────────────────┐
│  Repository      │  ← Spring Data JPA 쿼리
│  (JpaRepository) │
└────────┬─────────┘
         ▼
┌──────────────────┐
│  MariaDB 11.x   │  ← Flyway 관리 스키마
└──────────────────┘
```

### 4.3 인증/인가 흐름

```
┌─────────────────────────────────────────────────────────────────┐
│                     인증 방식 2가지                              │
├──────────────────────────────┬──────────────────────────────────┤
│  방식 1: auth/login (간단)    │  방식 2: OAuth 2.0 + PKCE (정식)  │
├──────────────────────────────┼──────────────────────────────────┤
│                              │                                  │
│  POST /auth/login            │  1. POST /oauth2/pushed_authorize│
│  Authorization: Basic ...    │     → request_uri (60초 유효)     │
│  Body: {rememberMe: true}    │                                  │
│                              │  2. GET /oauth2/authorize         │
│  → access_token (1시간)      │     ?request_uri=...             │
│  → refresh_token (24시간)    │     → 사용자 로그인 → auth code    │
│                              │                                  │
│  POST /auth/login            │  3. POST /oauth2/token            │
│  Body: {refreshToken: "..."}│     code + code_verifier (PKCE)   │
│  → 새 access_token 발급      │     → access_token (scope별)      │
│                              │                                  │
└──────────────────────────────┴──────────────────────────────────┘

scope별 접근 제어:

  service scope  ──→ credentials/list, credentials/info
  credential scope ──→ signHash, signDoc, credentials/info
  credential-creation ──→ credentials/create
  credential-deletion ──→ credentials/delete
```

---

## 5. 데이터 모델

### 5.1 ER 다이어그램 (핵심)

```
┌──────────┐     1:N      ┌──────────────┐     1:N     ┌──────────────┐
│  users   │─────────────→│ credentials  │────────────→│ certificates │
│          │              │              │             │              │
│ user_id  │              │ credential_id│             │ cert_order   │
│ email    │              │ key_algorithm│             │ cert_der     │
│ password │              │ key_status   │             │ cert_status  │
│ _hash    │              │ auth_mode    │             │ subject_dn   │
│ enabled  │              │ pin_hash     │             │ issuer_dn    │
│ locked   │              │ multisign    │             └──────────────┘
└──────────┘              └──────┬───────┘
     │                          │ 1:1          1:N
     │                          ▼              │
     │                    ┌──────────────┐     │
     │                    │  key_store   │     │
     │                    │              │     │
     │                    │encrypted_key │     │
     │                    │encryption_iv │     │
     │                    │public_key_der│     │
     │                    └──────────────┘     │
     │                                         ▼
     │  1:N    ┌──────────────┐         ┌──────────────┐
     ├────────→│   tokens     │         │  sad_tokens   │
     │         │ token_hash   │         │ sad_hash      │
     │         │ token_type   │         │ num_signatures│
     │         │ scope        │         │ expires_at    │
     │         │ revoked      │         │ used/revoked  │
     │         └──────────────┘         └──────────────┘
     │
     │  1:N    ┌──────────────┐
     └────────→│ otp_records  │
               │ otp_hash     │
               │ expires_at   │
               │ used         │
               └──────────────┘
```

### 5.2 보안 설계 원칙

| 데이터 | 저장 방식 | 이유 |
|--------|---------|------|
| 비밀번호 | BCrypt 해시 | 단방향 해시, brute-force 저항 |
| PIN | BCrypt 해시 | 비밀번호와 동일한 수준 |
| OTP | SHA-256 해시 | 일회용이므로 빠른 해시 사용 |
| SAD | SHA-256 해시로 조회 | 원본 저장 안 함, 해시로만 lookup |
| 개인키 | AES-256-GCM 암호화 | 복호화 가능해야 서명 수행 |
| JWT | SHA-256 해시로 추적 | 폐기(revoke) 추적용 |

---

## 6. 주요 서비스 상세

### 6.1 크리덴셜 인증 (CredentialAuthorizeService)

전자서명의 핵심 보안 관문입니다. 사용자가 "나는 이 키의 주인이다"를 증명하는 과정입니다.

```
authorize(userId, request)
├── 1. 사용자 존재 확인 (UserRepository)
├── 2. 크리덴셜 소유권 검증 (credential.user.userId == authenticatedUserId)
├── 3. PIN 검증
│   ├── null/blank 체크
│   ├── 잠금 상태 확인 (15분 잠금)
│   ├── BCrypt 비교
│   ├── 실패 → failedAttempts++ (5회 초과 시 잠금)
│   └── 성공 → failedAttempts 초기화
├── 4. OTP 검증 (auth_expression에 "OTP" 포함 시)
│   ├── SHA-256 해시 비교
│   └── 일회용 소비 (used=true)
├── 5. numSignatures 검증 (1 ~ multisign 범위)
├── 6. SAD 발급 (32바이트 랜덤 → Base64url, 300초 유효)
└── 반환: {SAD, expiresIn: 300}
```

### 6.2 서명 수행 (SignHashService)

```
signHash(request, authenticatedUserId)
├── 1. 비동기 모드 거부 (operationMode="A" → 501)
├── 2. 크리덴셜 검증 (소유권 + 키 활성 상태)
├── 3. 해시/서명 알고리즘 OID 검증
├── 4. SAD 검증 + 소비 (카운터 감소)
├── 5. 각 해시에 대해:
│   ├── Base64 디코딩
│   ├── KeyManagementService.sign()
│   │   ├── key_store에서 암호화된 개인키 조회
│   │   ├── AES-256-GCM 복호화
│   │   ├── JCA Signature로 서명
│   │   └── 개인키 메모리에서 즉시 폐기
│   └── 결과 Base64 인코딩
└── 반환: {signatures: [...], transactionID}
```

### 6.3 문서 서명 (SignDocService)

signHash와 유사하지만, 해시 대신 문서를 받아 AdES 형식으로 서명합니다.

```
signDoc(request, authenticatedUserId)
├── 1~4. signHash와 동일 (크리덴셜/SAD 검증)
├── 5. 인증서 체인 로드 (certificates 테이블)
├── 6. 각 문서에 대해:
│   ├── signature_format에 따라 빌더 선택:
│   │   ├── "C" → CadesSignatureBuilder (ASN.1/CMS 바이너리)
│   │   ├── "X" → XadesSignatureBuilder (XML 서명)
│   │   ├── "P" → PadesSignatureBuilder (PDF 서명, PDFBox)
│   │   └── "J" → JadesSignatureBuilder (JWS JSON)
│   └── 서명 결과를 Base64 인코딩
└── 반환: {documents: [...], transactionID}
```

---

## 7. 에러 처리

### 7.1 CSC 에러 형식

모든 에러 응답은 다음 JSON 형식을 따릅니다:

```json
{
  "error": "invalid_request",
  "error_description": "numSignatures must be at least 1"
}
```

### 7.2 주요 에러 코드

| 에러 코드 | HTTP | 발생 상황 |
|-----------|------|---------|
| `invalid_request` | 400 | 잘못된 파라미터, 검증 실패 |
| `authentication_error` | 400 | 로그인 실패 (잘못된 비밀번호) |
| `invalid_authentication_data` | 400 | PIN/OTP 검증 실패 |
| `invalid_SAD` | 400 | SAD 미존재, 만료, 소진 |
| `SAD_expired` | 400 | SAD 유효기간 초과 |
| `credential_not_found` | 400 | 크리덴셜 없음 |
| `access_denied` | 403 | 권한 부족, 계정 잠금 |
| `invalid_hash` | 400 | 잘못된 Base64 해시값 |
| `not_supported` | 501 | 미지원 기능 (비동기 모드) |
| `temporarily_unavailable` | 429 | Rate limit 초과 |
| `server_error` | 500 | 서버 내부 오류 |

### 7.3 예외 처리 구조

```
CscException (커스텀 RuntimeException)
├── error: CscErrorResponse (에러 코드 enum)
├── message: String (error_description)
├── httpStatus: HttpStatus
└── 팩토리 메서드: .invalidRequest(), .credentialNotFound(), .invalidSad() 등

GlobalExceptionHandler (@RestControllerAdvice)
├── CscException → CSC JSON 에러 응답
├── MethodArgumentNotValidException → 400 + 필드별 에러
├── AccessDeniedException → 403
└── Exception → 500 server_error
```

---

## 8. 기술 스택 요약

| 영역 | 기술 | 버전 |
|------|------|------|
| 언어 | Java | 21 |
| 프레임워크 | Spring Boot | 3.4.2 |
| 인증 | Spring Authorization Server | (Spring Boot BOM) |
| JWT | Nimbus JOSE JWT | (Spring Boot BOM) |
| 암호화 | Bouncy Castle | bcprov/bcpkix/bcmail-jdk18on |
| PDF | Apache PDFBox | 3.0.3 |
| DB | MariaDB | 11.x |
| ORM | Spring Data JPA + Hibernate | (Spring Boot BOM) |
| 마이그레이션 | Flyway | (Spring Boot BOM) |
| Rate Limit | Bucket4j + Caffeine | 8.14.0 |
| 빌드 | Gradle (multi-module) | 9.3.1 |
| 테스트 | JUnit 5 + Mockito + Testcontainers | (Spring Boot BOM) |

---

## 9. 개발 환경 실행

### 9.1 빌드

```bash
./gradlew build
```

### 9.2 로컬 실행

```bash
# MariaDB 실행 필요 (Docker 권장)
docker run -d --name mariadb \
  -e MYSQL_ROOT_PASSWORD=root \
  -e MYSQL_DATABASE=csc_rssp \
  -e MYSQL_USER=csc_user \
  -e MYSQL_PASSWORD=changeme \
  -p 3306:3306 mariadb:11

# 앱 실행
./gradlew bootRun
```

### 9.3 테스트

```bash
./gradlew test                  # 전체 테스트
./gradlew :app:test             # 통합 테스트 (Testcontainers 사용)
./gradlew :signatures:test      # 서명 모듈 단위 테스트
```

### 9.4 접속

- API: `https://localhost:8443/csc/v2/info` (자체서명 TLS)
- Swagger: `https://localhost:8443/swagger-ui.html`
- Actuator: `https://localhost:8443/actuator/health`

---

## 10. 코드 컨벤션

| 규칙 | 설명 |
|------|------|
| **DTO** | Java record 사용 (Lombok 금지) |
| **Entity** | Lombok 허용 (`@Data`, `@Builder` 등) |
| **설정** | `@ConfigurationProperties` 우선 (`@Value` 최소화) |
| **Jackson** | `@JsonProperty`로 CSC 스펙 필드명 정확히 매핑 |
| **에러** | 항상 `{"error":"...", "error_description":"..."}` 형식 |
| **보안** | 비밀번호/키/SAD/OTP는 절대 로깅 금지 |
| **난수** | `SecureRandom`만 사용 (`java.util.Random` 금지) |
| **개인키** | AES-256-GCM 암호화 저장, 로그 출력 금지 |
| **마이그레이션** | 기존 Flyway 파일 수정 금지, 항상 새 버전 추가 |

---

## 11. AdES 서명 형식 이해

CSC가 지원하는 4가지 전자서명 형식:

| 코드 | 이름 | 기반 | 용도 | 파일 |
|------|------|------|------|------|
| **C** | CAdES | CMS/PKCS#7 (바이너리) | 범용 전자서명 | `CadesSignatureBuilder` |
| **X** | XAdES | XML Digital Signature | XML 문서 서명 | `XadesSignatureBuilder` |
| **P** | PAdES | PDF 서명 | PDF 내장 서명 (Adobe Reader 호환) | `PadesSignatureBuilder` |
| **J** | JAdES | JWS JSON Serialization | REST API 응답 서명 | `JadesSignatureBuilder` |

### 서명 봉투 속성 (Envelope Property)

| 속성 | 설명 | 기본 형식 |
|------|------|---------|
| `attached` | 원본 문서 + 서명이 하나의 파일로 결합 | PAdES, JAdES |
| `detached` | 서명만 별도 파일 (원본과 분리) | CAdES |
| `enveloped` | 서명이 문서 내부에 포함 | XAdES |
| `enveloping` | 문서가 서명 내부에 포함 | CAdES |

### 적합성 수준 (Conformance Level)

| 수준 | 설명 | 포함 요소 |
|------|------|---------|
| **AdES-B-B** | 기본 서명 | 서명 + 인증서 + 서명 시각 |
| **AdES-B-T** | 타임스탬프 추가 | B-B + TSA 타임스탬프 토큰 |
