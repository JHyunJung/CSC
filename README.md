# CSC API V2.2 RSSP Server

Cloud Signature Consortium API V2.2 기반 **Remote Signing Service Provider(RSSP)** 구현체입니다.
클라우드 환경에서 전자서명 키를 안전하게 관리하고, 표준 REST API를 통해 원격 전자서명을 수행합니다.

## Quick Start

```bash
# 1. MariaDB 시작 (Homebrew 기준)
brew services start mariadb@10.6

# 2. DB 생성
mariadb -u <your-user> -e "
  CREATE DATABASE IF NOT EXISTS csc_rssp_local;
  CREATE USER IF NOT EXISTS 'csc_user'@'localhost' IDENTIFIED BY 'localpass';
  GRANT ALL PRIVILEGES ON csc_rssp_local.* TO 'csc_user'@'localhost';
  FLUSH PRIVILEGES;"

# 3. 빌드 (통합 테스트 제외)
./gradlew clean build -x :app:test

# 4. 실행
./gradlew :app:bootRun --args='--spring.profiles.active=local'

# 5. 확인
curl -sk -X POST https://localhost:8443/csc/v2/info \
  -H "Content-Type: application/json" -d '{}'
```

접속 URL:
- API: `https://localhost:8443/csc/v2/info`
- Swagger UI: `https://localhost:8443/swagger-ui.html`
- Health: `https://localhost:8443/actuator/health`

> TLS 자체서명 인증서를 사용하므로 `curl -k` 또는 브라우저에서 예외 허용이 필요합니다.

---

## 프로젝트 개요

### CSC란?

**CSC(Cloud Signature Consortium) API**는 클라우드에서 전자서명을 수행하기 위한 국제 표준 REST API 규격입니다.

```
[기존 전자서명]                        [CSC 원격 서명]
사용자 PC에 개인키 저장                서버(RSSP)에 개인키 보관
→ USB/스마트카드 필요                 → REST API로 어디서든 서명
→ 국가별 규격 상이                    → eIDAS 기반 글로벌 표준
```

사용자는 PIN + OTP 인증 후 SAD(Signature Activation Data) 토큰을 발급받아 서명을 요청합니다.

### 기술 스택

| 영역 | 기술 | 비고 |
|---|---|---|
| Language | Java 17 | |
| Framework | Spring Boot 3.4.2 | Spring Authorization Server 포함 |
| Crypto | Bouncy Castle | bcprov/bcpkix/bcmail-jdk18on |
| PDF | Apache PDFBox 3.x | PAdES 서명용 |
| Database | MariaDB 10.6+ | Flyway 마이그레이션 (V1~V13) |
| Build | Gradle multi-module | 7개 모듈 |
| Test | JUnit 5, Mockito, Testcontainers | 224개 테스트 |

---

## 모듈 구조

```
csc/
├── app/              Spring Boot 메인 앱 (진입점, 설정, Flyway)
├── common/           공유 DTO, Entity, Repository, 에러 처리
├── auth/             OAuth 2.0 Authorization Server, auth/login, PAR/RAR
├── credentials/      Credential CRUD, authorize (PIN+OTP→SAD), sendOTP
├── signatures/       signHash, signDoc, AdES 빌더 4종, timestamp
├── cert/             X.509 인증서 생성 (Bouncy Castle 자체서명 CA)
└── hsm/              키 관리 (AES-256-GCM 암호화, RSA/EC 서명)
```

의존성: `app` → `auth`, `credentials`, `signatures`, `cert` → `hsm` → `common`

---

## API 엔드포인트

모든 엔드포인트는 `POST /csc/v2/` 하위이며, JSON 요청/응답입니다.

### 공개 (인증 불필요)

| Endpoint | 설명 |
|---|---|
| `/csc/v2/info` | RSSP 서버 기능 정보 (스펙 MANDATORY) |
| `/csc/v2/auth/login` | HTTP Basic Auth → JWT 토큰 발급 |

### 인증 필요 (Bearer JWT)

| Endpoint | 필요 Scope | 설명 |
|---|---|---|
| `/credentials/list` | service | 크리덴셜 목록 조회 |
| `/credentials/info` | service/credential | 크리덴셜 상세 정보 |
| `/credentials/create` | credential-creation | 키쌍 생성 + 인증서 발급 |
| `/credentials/delete` | credential-deletion | 크리덴셜 삭제 + 인증서 폐기 |
| `/credentials/authorize` | (인증됨) | PIN+OTP 검증 → SAD 발급 |
| `/credentials/sendOTP` | (인증됨) | OTP 이메일 발송 |
| `/signatures/signHash` | credential | 해시값에 전자서명 |
| `/signatures/signDoc` | credential | 문서에 AdES 서명 (CAdES/XAdES/PAdES/JAdES) |
| `/signatures/timestamp` | service | RFC 3161 타임스탬프 |
| `/auth/revoke` | (인증됨) | 토큰 폐기 |

### OAuth 2.0

| Endpoint | 설명 |
|---|---|
| `/oauth2/authorize` | Authorization Code + PKCE (S256) |
| `/oauth2/token` | Auth Code / Client Credentials / Refresh Token |
| `/oauth2/revoke` | RFC 7009 토큰 폐기 |
| `/oauth2/pushed_authorize` | PAR (RFC 9126) |

---

## 핵심 서명 흐름

```
1. 로그인          POST /auth/login (Basic Auth) → access_token
2. 크리덴셜 생성    POST /credentials/create → credentialID
3. OTP 요청        POST /credentials/sendOTP → 이메일로 6자리 OTP
4. 인증 (SAD 발급)  POST /credentials/authorize (PIN + OTP) → SAD (5분 유효)
5. 서명            POST /signatures/signHash (SAD + hashes) → signatures
   또는            POST /signatures/signDoc (SAD + documents) → 서명된 문서
```

---

## 프로젝트 문서

| 문서 | 위치 | 설명 |
|---|---|---|
| **프로젝트 가이드** | [`docs/PROJECT-GUIDE.md`](docs/PROJECT-GUIDE.md) | 프로젝트 상세 이해 문서 (코드 흐름도, ER 다이어그램, 서비스 상세) |
| **DB 스키마 가이드** | [`docs/DATABASE-SCHEMA.md`](docs/DATABASE-SCHEMA.md) | 9개 테이블 상세, ER 다이어그램, Flyway 마이그레이션 히스토리 |
| **스펙 준수 보고서** | [`docs/CSC-V2.2-SPEC-COMPLIANCE-REPORT.md`](docs/CSC-V2.2-SPEC-COMPLIANCE-REPORT.md) | CSC V2.2 대비 구현 갭 분석 (90% 준수) |
| **액션 플랜** | [`csc-api-rssp-action-plan.md`](csc-api-rssp-action-plan.md) | 21주 개발 계획, WBS, 마일스톤 |
| **진행 현황** | [`STATUS.md`](STATUS.md) | 스프린트별 태스크 완료 현황 (56/59) |
| **CSC 스펙 원문** | [`csc-api.pdf`](csc-api.pdf) | CSC API V2.2.0.0 공식 스펙 (109p) |
| **환경 변수 템플릿** | [`.env.example`](.env.example) | 필수 환경 변수 목록 |

### 코드를 처음 읽는다면

1. **[`docs/PROJECT-GUIDE.md`](docs/PROJECT-GUIDE.md)** 를 먼저 읽으세요 — CSC 개념, 모듈 구조, 전체 흐름도, 데이터 모델이 정리되어 있습니다.
2. `POST /csc/v2/info` 응답을 확인하세요 — 서버가 지원하는 기능의 전체 목록입니다.
3. 핵심 코드 경로: `Controller → Service → Repository` 패턴을 따릅니다.
4. 서명 흐름을 따라가세요: `CredentialAuthorizeService` (SAD 발급) → `SignHashService` (서명 수행)

---

## 개발 환경

### 필수 요구사항

- Java 17+
- MariaDB 10.6+ (로컬 또는 Docker)
- Gradle 9.x (gradlew 포함)

### 프로파일별 설정

| 프로파일 | DB | SSL | 용도 |
|---|---|---|---|
| `local` | localhost:3306/csc_rssp_local | 자체서명 dev 인증서 | 로컬 개발 |
| `dev` | Docker MariaDB | 자체서명 | Docker Compose 개발 |
| `test` | H2 in-memory | 비활성 | 단위 테스트 |
| `integration-test` | Testcontainers MariaDB | 비활성 | 통합 테스트 |
| `prod` | 외부 MariaDB | 실서비스 인증서 | 운영 |

### 빌드 및 테스트

```bash
# 전체 빌드 (Docker 없이 — 통합 테스트 제외)
./gradlew clean build -x :app:test

# 단위 테스트만 실행
./gradlew test -x :app:test

# 특정 모듈 테스트
./gradlew :signatures:test
./gradlew :auth:test

# 통합 테스트 (Docker 필요)
./gradlew :app:test
```

### Docker Compose (전체 환경)

```bash
docker-compose up -d          # MariaDB + App + MailHog
docker-compose --profile dev up -d  # MailHog 포함
```

---

## 보안 설계

| 항목 | 구현 |
|---|---|
| 통신 | TLS 1.2/1.3 only (SSL 비활성) |
| 인증 | OAuth 2.0 + PKCE (S256 필수), HTTP Basic |
| 개인키 | AES-256-GCM 암호화 저장 |
| 비밀번호/PIN | BCrypt 해시 |
| OTP/SAD/토큰 | SHA-256 해시 (평문 미저장) |
| PIN 잠금 | 5회 실패 → 15분 잠금 |
| OTP 보호 | 3회 실패 → OTP 무효화 |
| Rate Limit | IP당 60 req/min (Bucket4j) |
| 감사 로깅 | 모든 API 호출 비동기 기록 |

---

## 코드 컨벤션

| 규칙 | 설명 |
|---|---|
| DTO | Java record (Lombok 금지) |
| Entity | Lombok 허용 |
| 설정 | `@ConfigurationProperties` 우선 |
| JSON 필드명 | `@JsonProperty`로 CSC 스펙과 정확히 일치 |
| 에러 형식 | `{"error": "...", "error_description": "..."}` |
| 난수 | `SecureRandom` only |
| Flyway | 기존 마이그레이션 수정 금지, 새 버전 추가만 허용 |

---

## 스펙 준수 현황

- **구현 엔드포인트**: 13/17 (76%) — 미구현 4개는 모두 OPTIONAL (SCAL2, 비동기 모드)
- **DTO 필드 정확성**: ~92%
- **보안 준수**: ~98%
- **전체 V2.2 준수율**: ~90%

상세 분석: [`docs/CSC-V2.2-SPEC-COMPLIANCE-REPORT.md`](docs/CSC-V2.2-SPEC-COMPLIANCE-REPORT.md)

---

## License

이 프로젝트는 CSC API V2.2.0.0 스펙을 구현한 것으로, 스펙 자체는 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 라이선스를 따릅니다.
