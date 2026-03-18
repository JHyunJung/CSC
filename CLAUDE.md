# CSC API V2.2 RSSP Server — Project Configuration

## Project Overview

**Product**: CSC API V2.2 RSSP Server (Remote Signing Service Provider)
**Spec**: Cloud Signature Consortium API V2.2.0.0 (csc-api.pdf)
**Action Plan**: csc-api-rssp-action-plan.md (v1.1, 21–22 weeks)
**Base Path**: `/csc/v2/`

## Tech Stack

- **Language**: Java 21
- **Framework**: Spring Boot 3.x, Spring Authorization Server
- **Crypto**: Bouncy Castle (bcprov-jdk18on, bcpkix-jdk18on, bcmail-jdk18on) — NO EU DSS
- **PDF**: Apache PDFBox 3.x (PAdES only)
- **Database**: MariaDB 11.x with Flyway migrations
- **Build**: Gradle multi-module
- **Container**: Docker Compose
- **CI/CD**: GitLab CI/CD (closed network)

## Module Structure

```
csc/
├── common/          # Shared DTOs, utilities, constants
├── auth/            # OAuth 2.0 Authorization Server, token management
├── credentials/     # Credential CRUD, authorization, OTP
├── signatures/      # signHash, signDoc, AdES format implementations
├── cert/            # X.509 certificate generation (Bouncy Castle)
├── hsm/             # Key management, PKCS#11 abstraction
└── app/             # Spring Boot application, config, Flyway migrations
```

## Team Structure

- **PM** (`pm`): Permanent coordinator — sole contact with user, manages agent lifecycle
- **backend-dev**: Spring Boot, DTOs, DB schema, REST endpoints (on-demand)
- **auth-specialist**: OAuth 2.0 AS, PKCE, PAR, RAR, SAD (on-demand)
- **crypto-engineer**: Bouncy Castle AdES (CAdES/XAdES/PAdES/JAdES), signHash (on-demand)
- **cert-engineer**: X.509, key management, credential CRUD, OTP (on-demand)
- **devops-engineer**: Docker, CI/CD, Flyway, rate limiting, audit log (on-demand)
- **qa-tester**: JUnit 5, Testcontainers, 13 E2E scenarios (on-demand)
- **code-reviewer**: Phase gate reviews, security audit, spec compliance (on-demand)

## Reporting Hierarchy

- PM communicates with the user. All other agents report to PM only.
- Non-PM agents must NEVER communicate with the main session directly.

## File Ownership

| Directory | Owner Agent |
|-----------|------------|
| `common/` | backend-dev |
| `app/src/main/` | backend-dev |
| `app/src/main/resources/` | backend-dev |
| `app/src/main/resources/db/migration/` | devops-engineer |
| `auth/src/main/` | auth-specialist |
| `credentials/src/main/` | cert-engineer |
| `cert/src/main/` | cert-engineer |
| `hsm/src/main/` | cert-engineer |
| `signatures/src/main/` | crypto-engineer |
| `*/src/test/` | qa-tester |
| `docker-compose*.yml`, `Dockerfile` | devops-engineer |
| `.gitlab-ci.yml` | devops-engineer |
| Shared `build.gradle` (root) | PM coordination required |

## Branch Strategy

- Branch naming: `feature/{TASK-ID}-{short-desc}` (e.g., `feature/BE-001-project-scaffold`)
- No direct commits to `main`
- All phase-gate merges require `code-reviewer` approval

## Context Window Management

- All agents: compact at ~85% context usage before starting new tasks
- After compacting: report readiness to PM for re-assignment

## Failure Protocol

- Self-fix up to 3 attempts for build/compile errors
- Report to PM after 3 failed attempts
- Never silently skip failing tests or errors
- Scope ambiguity: stop and ask PM

## Status Tracking

- PM maintains `STATUS.md` at project root
- Status icons: ⏳ TODO → 🔄 IN_PROGRESS → 🔍 IN_REVIEW → ✅ DONE / ❌ FAILED
- All agents reference task IDs from the Action Plan

## Code Conventions

- Java 21: use records for DTOs, sealed classes for discriminated unions where appropriate
- Spring Boot 3.x: `@ConfigurationProperties` over `@Value` for complex config
- Lombok: allowed in entities and services, NOT in DTOs (use records)
- Jackson: `@JsonProperty` annotations must match CSC V2.2 spec field names exactly
- Error format: always `{"error": "...", "error_description": "..."}` for CSC endpoints
- No hardcoded secrets — all via environment variables
- No EU DSS library — Bouncy Castle only for all crypto operations
- `SecureRandom` only — never `java.util.Random` for crypto operations
- Private keys: always encrypted at rest (AES-256-GCM), never logged
- Flyway: never modify existing migrations, always add new V{n}__description.sql

## Milestones

| # | Milestone | Week | Success Criteria |
|---|-----------|------|-----------------|
| M1 | Foundation | 2 | `POST /csc/v2/info` returns valid V2.2 response |
| M2 | Auth System | 5 | Auth Code + PKCE flow issues valid access_token for all scopes |
| M3 | Credentials | 8 | credentials/list → authorize → SAD issued → verified |
| M4 | signHash + AdES Baseline | 10 | signHash produces valid sig; AdES ASN.1 builder passes unit tests |
| M5 | CAdES + PAdES | 14 | CAdES validates; PAdES opens in Adobe Reader |
| M6 | All AdES + signDoc | 17 | All 4 formats produce spec-compliant output |
| M7 | Production Ready | 21 | 13 CSC E2E scenarios pass; security audit complete |

## PM Autonomous Decisions

PM resolves these open items without user input:
- OTP delivery: Email-only for v1 (mock SMS stub)
- SCAL level: SCAL1 only for v1
- CA type: Self-signed CA via Bouncy Castle
- conformance_levels: AdES-B-B (+ AdES-B-T when timestamp ready)
- OAuth AS Metadata: Include `oauth2Issuer` in info response
- PDFBox version: PDFBox 3.x
- XAdES C14N: Exclusive C14N only
