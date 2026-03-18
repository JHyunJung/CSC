# CSC RSSP Server — Database Schema Guide

**DB Engine**: MariaDB 10.6+
**마이그레이션**: Flyway (V1~V13), 위치: `app/src/main/resources/db/migration/`
**JPA DDL**: `validate` (Flyway가 스키마 관리, Hibernate는 검증만)

---

## 스키마 관리 원칙

1. **Flyway가 유일한 스키마 변경 수단**입니다. JPA `ddl-auto`는 `validate`로 설정되어 Flyway 스키마와 Entity 불일치 시 기동 실패합니다.
2. **기존 마이그레이션 파일을 절대 수정하지 마세요.** 변경이 필요하면 새 `V{n}__description.sql` 파일을 추가합니다.
3. 로컬 DB를 초기화하려면 DB를 DROP 후 재생성하면 Flyway가 처음부터 다시 적용합니다.

```bash
# DB 초기화 (로컬 개발용)
mariadb -u jhyun -e "DROP DATABASE csc_rssp_local; CREATE DATABASE csc_rssp_local;"
# 앱 재시작 시 Flyway가 V1~V13 자동 적용
```

---

## ER 다이어그램

```
┌──────────┐     1:N      ┌──────────────┐     1:N     ┌──────────────┐
│  users   │─────────────→│ credentials  │────────────→│ certificates │
│          │              │              │             │              │
│ id (PK)  │              │ id (PK)      │             │ id (PK)      │
│ user_id  │              │ credential_id│             │ cert_order   │
│ email    │              │ user_id (FK) │             │ cert_der     │
│ password │              │ key_algorithm│             │ cert_status  │
│ _hash    │              │ key_status   │             │ subject_dn   │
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
     │         │ revoked      │         │ expires_at    │
     │         └──────────────┘         └──────────────┘
     │
     │  1:N    ┌──────────────┐         ┌──────────────┐
     └────────→│ otp_records  │         │  audit_log   │
               │ otp_hash     │         │ event_time   │
               │ expires_at   │         │ api_method   │
               │ used         │         │ result       │
               └──────────────┘         └──────────────┘

               ┌──────────────┐
               │ par_requests │
               │ request_uri  │
               │ params_json  │
               │ expires_at   │
               └──────────────┘
```

---

## 테이블 상세

### 1. `users` (V1)

사용자 계정. `auth/login`과 OAuth resource owner 역할.

| 컬럼 | 타입 | 설명 |
|---|---|---|
| `id` | BIGINT PK | Auto increment |
| `user_id` | VARCHAR(100) UNIQUE | 로그인 ID |
| `email` | VARCHAR(255) UNIQUE | OTP 발송 이메일 |
| `password_hash` | VARCHAR(255) | BCrypt 해시 |
| `enabled` | BOOLEAN | 계정 활성 상태 |
| `locked` | BOOLEAN | 계정 잠금 상태 |
| `failed_attempts` | INT | 연속 로그인 실패 횟수 |
| `locked_until` | DATETIME | 잠금 해제 시각 (5회 실패 → 15분) |
| `created_at` | DATETIME | 생성 시각 |
| `updated_at` | DATETIME | 수정 시각 (ON UPDATE) |

### 2. `credentials` (V2, V10, V13)

키쌍 + 인증서 바인딩. CSC의 핵심 엔티티.

| 컬럼 | 타입 | 설명 |
|---|---|---|
| `id` | BIGINT PK | Auto increment |
| `credential_id` | VARCHAR(255) UNIQUE | CSC credentialID (UUID) |
| `user_id` | BIGINT FK → users.id | 소유자 |
| `description` | VARCHAR(500) | 사용자 설명 |
| `signature_qualifier` | VARCHAR(100) | `eu_eidas_qes`, `eu_eidas_aes` 등 |
| `key_status` | VARCHAR(20) | `enabled` / `disabled` |
| `key_algorithm` | VARCHAR(20) | `RSA` / `EC` |
| `key_length` | INT | RSA: 2048/3072/4096 |
| `key_curve` | VARCHAR(20) | EC: `P-256` / `P-384` |
| `auth_mode` | VARCHAR(20) | `explicit` (PIN+OTP) / `implicit` |
| `auth_expression` | VARCHAR(255) | 예: `PIN AND OTP` |
| `multisign` | INT | SAD당 최대 서명 횟수 |
| `pin_hash` | VARCHAR(255) | BCrypt 해시 PIN (V10) |
| `pin_failed_attempts` | INT | PIN 연속 실패 횟수 (V13) |
| `pin_locked_until` | DATETIME | PIN 잠금 해제 시각 (V13) |

### 3. `certificates` (V3)

X.509 인증서 체인. credential당 N개 (EE, Intermediate, Root).

| 컬럼 | 타입 | 설명 |
|---|---|---|
| `id` | BIGINT PK | |
| `credential_id` | BIGINT FK → credentials.id | |
| `cert_order` | INT | 0=End-Entity, 1=Intermediate, 2+=Root |
| `cert_status` | VARCHAR(20) | `valid` / `expired` / `revoked` / `suspended` |
| `serial_number` | VARCHAR(100) | Hex 인코딩 시리얼 |
| `subject_dn` | VARCHAR(500) | Subject Distinguished Name |
| `issuer_dn` | VARCHAR(500) | Issuer Distinguished Name |
| `valid_from` | DATETIME | notBefore |
| `valid_to` | DATETIME | notAfter |
| `cert_der` | LONGBLOB | DER 인코딩 인증서 바이트 |
| `cert_sha256` | VARCHAR(64) | SHA-256 핑거프린트 (hex) |
| `revocation_reason` | VARCHAR(50) | CRL 사유 (폐기 시) |
| `revoked_at` | DATETIME | 폐기 시각 |

### 4. `key_store` (V4)

암호화된 개인키. credential과 1:1 관계.

| 컬럼 | 타입 | 설명 |
|---|---|---|
| `id` | BIGINT PK | |
| `credential_id` | BIGINT FK UNIQUE → credentials.id | 1:1 |
| `key_algorithm` | VARCHAR(20) | RSA / EC |
| `key_length` | INT | RSA 키 길이 |
| `key_curve` | VARCHAR(20) | EC 커브명 |
| `encrypted_key` | LONGBLOB | **AES-256-GCM 암호화된** PKCS#8 DER 개인키 |
| `encryption_iv` | VARBINARY(16) | AES-GCM IV (12바이트) |
| `encryption_tag` | VARBINARY(32) | AES-GCM 인증 태그 (16바이트) |
| `key_version` | INT | 키 로테이션 버전 |
| `public_key_der` | BLOB | DER 인코딩 공개키 |

> **보안**: 개인키는 **절대 평문으로 저장되지 않습니다**. AES-256-GCM으로 암호화되며, 서명 시에만 메모리에서 복호화 후 즉시 폐기됩니다.

### 5. `tokens` (V5, V12)

`auth/login`으로 발급된 서비스 토큰 추적. OAuth AS 토큰은 별도 관리.

| 컬럼 | 타입 | 설명 |
|---|---|---|
| `id` | BIGINT PK | |
| `token_value` | VARCHAR(512) | ~~Deprecated~~ (V12에서 평문 제거, 빈 문자열) |
| `token_hash` | VARCHAR(64) | SHA-256 해시 (조회/폐기 키) |
| `token_type` | VARCHAR(20) | `access` / `refresh` / `service` |
| `user_id` | BIGINT FK → users.id | |
| `scope` | VARCHAR(500) | 부여된 스코프 |
| `issued_at` | DATETIME | |
| `expires_at` | DATETIME | |
| `revoked` | BOOLEAN | 폐기 여부 |
| `revoked_at` | DATETIME | |

### 6. `otp_records` (V6, V13)

OTP 발송 및 검증 기록.

| 컬럼 | 타입 | 설명 |
|---|---|---|
| `id` | BIGINT PK | |
| `credential_id` | BIGINT FK → credentials.id | |
| `user_id` | BIGINT FK → users.id | |
| `otp_hash` | VARCHAR(64) | SHA-256 해시 (평문 미저장) |
| `issued_at` | DATETIME | |
| `expires_at` | DATETIME | 5분 유효 |
| `used` | BOOLEAN | 일회용 소비 여부 |
| `used_at` | DATETIME | |
| `delivery_method` | VARCHAR(20) | `email` / `sms` (stub) |
| `delivery_target` | VARCHAR(255) | 발송 대상 |
| `failed_attempts` | INT | OTP 검증 실패 횟수 (V13, 3회 초과 시 무효화) |

### 7. `sad_tokens` (V7, V12)

Signature Activation Data. `credentials/authorize`에서 발급.

| 컬럼 | 타입 | 설명 |
|---|---|---|
| `id` | BIGINT PK | |
| `sad_value` | VARCHAR(512) | ~~Deprecated~~ (V12에서 평문 제거) |
| `sad_hash` | VARCHAR(64) | SHA-256 해시 (조회 키) |
| `credential_id` | BIGINT FK → credentials.id | |
| `user_id` | BIGINT FK → users.id | |
| `num_signatures` | INT | **잔여** 허용 서명 수 (서명마다 감소) |
| `total_signatures` | INT | 최초 요청된 numSignatures |
| `hash_algorithm_oid` | VARCHAR(100) | SCAL1에선 optional |
| `bound_hashes` | TEXT | SCAL2용 해시 바인딩 (JSON 배열) |
| `scal_level` | INT | 1 또는 2 |
| `issued_at` | DATETIME | |
| `expires_at` | DATETIME | 5분 유효 |
| `used` | BOOLEAN | num_signatures=0이면 true |
| `revoked` | BOOLEAN | 명시적 폐기 |

### 8. `audit_log` (V8)

모든 API 호출 감사 로그 (비동기 기록).

| 컬럼 | 타입 | 설명 |
|---|---|---|
| `id` | BIGINT PK | |
| `event_time` | DATETIME(3) | 밀리초 정밀도 |
| `user_id` | BIGINT | 미인증 요청은 NULL |
| `api_method` | VARCHAR(100) | CSC 메서드명 (예: `credentials/authorize`) |
| `http_method` | VARCHAR(10) | POST / GET |
| `request_path` | VARCHAR(500) | |
| `credential_id` | VARCHAR(255) | 해당 시 |
| `result` | VARCHAR(20) | `SUCCESS` / `ERROR` |
| `error_code` | VARCHAR(100) | 에러 시 CSC 에러 코드 |
| `client_ip` | VARCHAR(45) | IPv4/IPv6 |
| `user_agent` | VARCHAR(500) | |
| `duration_ms` | INT | 요청 처리 시간 |

### 9. `par_requests` (V9)

Pushed Authorization Request (PAR, RFC 9126) 임시 저장.

| 컬럼 | 타입 | 설명 |
|---|---|---|
| `id` | BIGINT PK | |
| `request_uri` | VARCHAR(500) UNIQUE | `urn:ietf:params:oauth:request_uri:{random}` |
| `client_id` | VARCHAR(255) | OAuth client_id |
| `user_id` | BIGINT | authorize 단계에서 채워짐 |
| `params_json` | TEXT | 인가 요청 파라미터 JSON |
| `expires_at` | DATETIME | 60초 유효 |
| `used` | BOOLEAN | 일회용 |

---

## 마이그레이션 히스토리

| 버전 | 파일 | 설명 |
|---|---|---|
| V1 | `create_users_table.sql` | users 테이블 |
| V2 | `create_credentials_table.sql` | credentials 테이블 |
| V3 | `create_certificates_table.sql` | certificates 테이블 |
| V4 | `create_key_store_table.sql` | key_store 테이블 (암호화 개인키) |
| V5 | `create_tokens_table.sql` | tokens 테이블 (auth/login 토큰) |
| V6 | `create_otp_records_table.sql` | otp_records 테이블 |
| V7 | `create_sad_tokens_table.sql` | sad_tokens 테이블 |
| V8 | `create_audit_log_table.sql` | audit_log 테이블 |
| V9 | `create_par_requests_table.sql` | par_requests 테이블 (PAR) |
| V10 | `add_credential_pin.sql` | credentials에 `pin_hash` 컬럼 추가 |
| V11 | `add_performance_indexes.sql` | sad_tokens, otp_records 만료 인덱스, audit 복합 인덱스 |
| V12 | `remove_plaintext_token_sad_values.sql` | 토큰/SAD 평문 값 제거 (보안 강화) |
| V13 | `add_brute_force_protection.sql` | OTP `failed_attempts`, 크리덴셜 `pin_failed_attempts`/`pin_locked_until` |

---

## 보안 저장 원칙

| 데이터 | 저장 방식 | 사유 |
|---|---|---|
| 비밀번호 | BCrypt 해시 | 단방향, 브루트포스 저항 |
| PIN | BCrypt 해시 | 비밀번호와 동일 수준 |
| OTP | SHA-256 해시 | 일회용, 빠른 해시 충분 |
| SAD | SHA-256 해시 | 평문 미저장, 해시로만 조회 |
| JWT 토큰 | SHA-256 해시 | 폐기(revoke) 추적용 |
| **개인키** | **AES-256-GCM 암호화** | 복호화 가능해야 서명 수행 |

---

## 새 마이그레이션 추가 방법

```bash
# 파일명 규칙: V{다음번호}__{설명}.sql (언더스코어 2개)
# 예: V14__add_credential_description_index.sql

touch app/src/main/resources/db/migration/V14__add_credential_description_index.sql
```

```sql
-- V14 — Add index for credential description search
CREATE INDEX idx_credentials_description ON credentials(description(100));
```

> Flyway `baseline-on-migrate: false`이므로, 빈 DB에서 시작하면 V1부터 순차 적용됩니다.
