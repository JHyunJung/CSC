# CSC API V2.2 RSSP Server — Agent Team Design

**Version**: 1.0
**Date**: 2026-02-28
**Source**: CSC API V2.2.0.0 Specification (csc-api.pdf) + Action Plan v1.1 (csc-api-rssp-action-plan.md)
**Total Templates**: 7 (1 permanent PM + 6 on-demand specialists)

---

## 1. Team Overview

PM-driven dynamic team for building a CSC API V2.2 compliant Remote Signing Service Provider (RSSP).
PM is the only permanent agent. All specialists are spawned per-sprint based on active tasks and removed when idle.
Max active team size: PM + 4 specialists at any time.

**Project**: Java 21 + Spring Boot 3.x + Spring Authorization Server + Bouncy Castle + Apache PDFBox + MariaDB
**Modules**: common, auth, credentials, signatures, hsm, cert, app (Gradle multi-module)
**AdES**: CAdES/XAdES/PAdES/JAdES implemented directly via Bouncy Castle (no EU DSS)

---

## 2. Team Roster

| # | Agent | Role | Model | Responsibility | Status |
|---|-------|------|-------|---------------|--------|
| 1 | `pm` | Project Manager | opus | Coordination, sprint planning, agent lifecycle, milestone tracking | 🟢 Permanent |
| 2 | `backend-dev` | Backend Developer | sonnet | Spring Boot modules, DTOs, DB schema, JPA, REST endpoints | On-demand |
| 3 | `auth-specialist` | Auth/OAuth Engineer | sonnet | OAuth 2.0 AS, PKCE, PAR, RAR, SAD, scope enforcement | On-demand |
| 4 | `crypto-engineer` | Crypto/Signature Engineer | sonnet | Bouncy Castle AdES (CAdES/XAdES/PAdES/JAdES), signHash, TSA | On-demand |
| 5 | `cert-engineer` | Cert/Key Engineer | sonnet | X.509, key management, PKCS#11 abstraction, credential CRUD, OTP | On-demand |
| 6 | `devops-engineer` | DevOps Engineer | sonnet | Docker Compose, GitLab CI/CD, Flyway, rate limiting, audit log | On-demand |
| 7 | `qa-tester` | QA Tester | sonnet | JUnit 5, Testcontainers, E2E 13 scenarios, security testing | On-demand |
| 8 | `code-reviewer` | Code Reviewer | opus | Phase gate review, security audit, CSC spec compliance | On-demand |

---

## 3. Agent Workflow

### Execution Flow

```
Sprint 1 (Phase 1 — Foundation, Week 1-2):
  PM spawns: backend-dev, devops-engineer
  backend-dev: BE-001 → BE-002 → BE-003 → BE-004 → BE-005 → BE-006 → BE-007 → BE-008 → BE-009 → BE-010
  devops-engineer: INF-001 → INF-003 (parallel with backend-dev)
  code-reviewer: M1 gate review
  PM validates M1 → removes devops-engineer (if no Phase 2 tasks)

Sprint 2 (Phase 2 — Auth, Week 3-5):
  PM spawns: auth-specialist, code-reviewer
  auth-specialist: AU-001 → AU-002 → AU-003 → AU-004 → AU-005 → AU-006 → AU-007 → AU-008 → AU-009 → AU-010 → AU-011
  code-reviewer: M2 gate review
  PM validates M2 → removes auth-specialist (task done)

Sprint 3 (Phase 3 — Credentials, Week 6-8):
  PM spawns: cert-engineer, backend-dev (for BE-006 P1 tasks)
  devops-engineer respawned: INF-004, INF-005, INF-006
  cert-engineer: CR-001 → CR-002 → CR-003 → CR-004 → CR-005 → CR-006 → CR-007 → CR-008 → CR-009
  PM validates M3 → Open Items resolution (OTP delivery, SCAL level, CA type)

Sprint 4 (Phase 4 — Signatures, Week 9-17):
  PM spawns: crypto-engineer, cert-engineer (for key interface)
  crypto-engineer: SG-002 → SG-100 → SG-001 → SG-003 → SG-005 → SG-006 → SG-004 → SG-007 → SG-008 → SG-009
  qa-tester: parallel QA for each AdES format as completed
  PM validates M4 → M5 → M6

Sprint 5 (Phase 5 — QA & Production, Week 18-21):
  PM spawns: qa-tester, devops-engineer, code-reviewer
  qa-tester: QA-002 → QA-003 → QA-004 → QA-005 → QA-006 → QA-007
  devops-engineer: INF-002
  code-reviewer: final security audit + M7 gate review
  PM validates M7 → project complete
```

### Reporting Hierarchy

```
[Main Session (User)]
        ↕
      [PM] ← sole point of contact with user
      ↕  ↕  ↕  ↕
[backend-dev] [auth-specialist] [crypto-engineer] [cert-engineer]
      ↕                                  ↕
[devops-engineer]               [qa-tester] [code-reviewer]
```

### File Ownership & Branch Strategy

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

**Branch Rules:**
- Branch per task: `feature/{TASK-ID}-{short-desc}`
- Never commit directly to `main`
- Merge requires `code-reviewer` approval at phase gates
- PM resolves merge conflicts on shared files

### Failure & Rollback Protocol

```
[Agent fails] → Report to PM (task ID, error, attempts made)
  PM evaluates:
  ├── Retry: same agent + more context (1st failure)
  ├── Reassign: different agent (2nd failure)
  ├── Rollback: git revert branch (data corruption risk)
  ├── Escalate: flag to user (architectural decision needed)
  └── Remove & Respawn: delete agent, create fresh instance with better context
```

| Failure Type | Action | Owner |
|-------------|--------|-------|
| Build/compile error | Agent self-fixes ×3, then reports to PM | Agent → PM |
| AdES validation failure | crypto-engineer compares vs ETSI reference, PM escalates if stuck | crypto-engineer → PM |
| Spring AS extension blocked | auth-specialist reports, PM decides custom endpoint fallback | auth-specialist → PM |
| PAdES Adobe Reader failure | qa-tester flags, crypto-engineer fixes ByteRange/CMS structure | qa-tester → PM → crypto-engineer |
| DB migration failure | devops-engineer adds new V{n} migration (never modify existing) | devops-engineer → PM |
| Scope ambiguity | Agent stops, asks PM | Agent → PM |

### Dynamic Agent Spawn/Remove Rules

**Spawn trigger**: domain has 2+ tasks in current sprint
**Remove trigger**: no remaining tasks AND no tasks in next sprint
**Max active**: PM + 4 specialists (merge roles if exceeded)
**Auto-remove**: 2+ consecutive sprints idle

---

## 4. Task-to-Agent Mapping

### Phase 1 — Foundation (M1, Week 1-2)

| Task ID | Task | Agent | Dependencies |
|---------|------|-------|-------------|
| BE-001 | Spring Boot multi-module scaffold | backend-dev | - |
| BE-002 | CSC API common DTOs | backend-dev | BE-001 |
| BE-003 | Global error handling | backend-dev | BE-001 |
| BE-004 | TLS configuration | backend-dev | BE-001 |
| BE-005 | Base URI `/csc/v2/` routing | backend-dev | BE-001 |
| BE-006 | `clientData` parameter support | backend-dev | BE-002 |
| BE-007 | OpenAPI 3.0 / Swagger UI | backend-dev | BE-002 |
| BE-008 | `info` API implementation | backend-dev | BE-002, BE-005 |
| BE-009 | Database schema design | backend-dev | BE-001 |
| BE-010 | JPA entity & repository layer | backend-dev | BE-009 |
| INF-001 | Docker Compose environment | devops-engineer | BE-001 |
| INF-003 | Spring profiles (local/dev/staging/prod) | devops-engineer | BE-001 |
| QA-001 | Unit test framework setup | backend-dev | BE-001 |

### Phase 2 — Auth (M2, Week 3-5)

| Task ID | Task | Agent | Dependencies |
|---------|------|-------|-------------|
| AU-001 | Spring Authorization Server setup | auth-specialist | BE-001, BE-009 |
| AU-002 | OAuth 2.0 scope definitions | auth-specialist | AU-001 |
| AU-003 | `oauth2/authorize` endpoint | auth-specialist | AU-001, AU-002 |
| AU-004 | PKCE mandatory enforcement | auth-specialist | AU-003 |
| AU-005 | `oauth2/token` endpoint | auth-specialist | AU-003 |
| AU-006 | `oauth2/revoke` endpoint | auth-specialist | AU-005 |
| AU-007 | `oauth2/pushed_authorize` (PAR) | auth-specialist | AU-003 |
| AU-008 | Rich Authorization Requests (RAR) | auth-specialist | AU-003 |
| AU-009 | `auth/login` implementation | auth-specialist | BE-010 |
| AU-010 | `auth/revoke` implementation | auth-specialist | AU-009 |
| AU-011 | Scope-based access control | auth-specialist | AU-002, AU-005 |

### Phase 3 — Credentials (M3, Week 6-8)

| Task ID | Task | Agent | Dependencies |
|---------|------|-------|-------------|
| CR-001 | Software key management module | cert-engineer | BE-001 |
| CR-002 | X.509 certificate module | cert-engineer | CR-001 |
| CR-003 | `credentials/list` | cert-engineer | BE-010, CR-002 |
| CR-004 | `credentials/info` | cert-engineer | CR-003 |
| CR-005 | `credentials/create` | cert-engineer | CR-001, CR-002, AU-011 |
| CR-006 | `credentials/delete` | cert-engineer | CR-003, AU-011 |
| CR-007 | `credentials/authorize` | cert-engineer | CR-004, CR-009 |
| CR-008 | SAD management | cert-engineer | CR-007 |
| CR-009 | `credentials/sendOTP` | cert-engineer | BE-010 |
| INF-004 | Flyway database migration | devops-engineer | BE-009 |
| INF-005 | Rate limiting (429) | devops-engineer | BE-005 |
| INF-006 | Audit logging | devops-engineer | BE-003 |

### Phase 4 — Signatures (M4-M6, Week 9-17)

| Task ID | Task | Agent | Dependencies |
|---------|------|-------|-------------|
| SG-002 | Signature algorithm support | crypto-engineer | CR-001 |
| SG-100 | AdES baseline utility layer (BC) | crypto-engineer | SG-002, CR-002 |
| SG-001 | `signatures/signHash` | crypto-engineer | CR-001, CR-008, AU-011 |
| SG-003 | CAdES signature | crypto-engineer | SG-001, SG-100 |
| SG-005 | PAdES signature | crypto-engineer | SG-001, SG-100, SG-003 |
| SG-006 | JAdES signature | crypto-engineer | SG-001, SG-100 |
| SG-004 | XAdES signature | crypto-engineer | SG-001, SG-100 |
| SG-007 | `signatures/signDoc` orchestration | crypto-engineer | SG-003, SG-004, SG-005, SG-006 |
| SG-008 | `signatures/timestamp` | crypto-engineer | SG-002 |
| SG-009 | Multi-signature support | crypto-engineer | SG-001, CR-008 |

### Phase 5 — QA & Production (M7, Week 18-21)

| Task ID | Task | Agent | Dependencies |
|---------|------|-------|-------------|
| QA-002 | Auth module unit tests | qa-tester | AU-005 |
| QA-003 | Credential module unit tests | qa-tester | CR-007 |
| QA-004 | Signature module unit tests | qa-tester | SG-007 |
| QA-005 | Integration tests (Testcontainers) | qa-tester | QA-002, QA-003 |
| QA-006 | E2E workflow tests (13 scenarios) | qa-tester | SG-007, AU-008 |
| QA-007 | Security testing | qa-tester | QA-006 |
| INF-002 | GitLab CI/CD pipeline | devops-engineer | INF-001 |
| DOC-001 | OpenAPI 3.0 spec finalization | backend-dev | SG-007 |
| DOC-002 | Deployment guide | devops-engineer | INF-002 |
| DOC-003 | API test collection | qa-tester | QA-006 |

---

## 5. Model & Tool Strategy

| Agent | Model | Rationale |
|-------|-------|-----------|
| pm | claude-opus-4-6 | Complex coordination, multi-sprint planning, architectural decisions |
| code-reviewer | claude-opus-4-6 | Deep analysis, spec compliance, security audit |
| backend-dev | claude-sonnet-4-6 | Standard Spring Boot implementation |
| auth-specialist | claude-sonnet-4-6 | RFC-guided OAuth 2.0 implementation |
| crypto-engineer | claude-sonnet-4-6 | Bouncy Castle API usage, complex but procedural |
| cert-engineer | claude-sonnet-4-6 | X.509/PKI implementation, well-defined APIs |
| devops-engineer | claude-sonnet-4-6 | Docker/CI/CD configuration |
| qa-tester | claude-sonnet-4-6 | Test writing, systematic verification |

> All agents inherit MCP tools from main session (tools field omitted in agent definitions).

---

## 6. Cost Estimation

| Agent | Model | Est. Tokens/Task | Tasks/Sprint | Est. Cost/Sprint |
|-------|-------|-----------------|--------------|------------------|
| pm | opus | ~80K | 1 (coordination) | ~$1.20 |
| backend-dev | sonnet | ~50K | 8 tasks | ~$3.00 |
| auth-specialist | sonnet | ~60K | 8 tasks | ~$3.60 |
| crypto-engineer | sonnet | ~80K | 10 tasks | ~$6.00 |
| cert-engineer | sonnet | ~50K | 8 tasks | ~$3.00 |
| devops-engineer | sonnet | ~30K | 4 tasks | ~$0.90 |
| qa-tester | sonnet | ~40K | 6 tasks | ~$1.80 |
| code-reviewer | opus | ~60K | 1 (phase gate) | ~$0.90 |
| **Total (active sprint)** | | | | **~$8–15/sprint** |

**Dynamic vs Static comparison:**
- Static team (all 7 active all 21 weeks): ~$420–630 total
- Dynamic team (PM + 4 max at any time): estimated ~$180–250 total
- **Estimated savings: ~40–60% via dynamic spawning**

**Optimization Tips:**
- Sonnet for all implementation agents saves ~80% vs opus
- Compact early to reduce wasted context tokens (PM enforces 85% rule)
- Parallelize independent tasks — same cost, faster delivery
- Phase 4 (crypto-engineer) is heaviest sprint — budget 2–3× normal sprint cost
- Phase 1 and 5 are lightest — max 2 agents active simultaneously

---

## 7. Open Items — PM Decision Authority

PM resolves these before each phase boundary without user input:

| # | Item | PM Decision | Rationale |
|---|------|-------------|-----------|
| 2 | OTP delivery for v1 | Email-only (mock SMS stub) | Simpler for v1; SMS via pluggable interface later |
| 3 | SCAL level for v1 | SCAL1 only | SCAL2 deferred to v1.1 per risk R4 |
| 4 | CA integration | Self-signed CA (Bouncy Castle) | No external dependency for v1 |
| 5 | conformance_levels | AdES-B-B only (+ AdES-B-T if timestamp works) | Baseline first; LT/LTA in v2 |
| 7 | OAuth AS Metadata (RFC 8414) | Include oauth2Issuer in info response | Low effort, improves interoperability |
| 8 | PDFBox version | PDFBox 3.x | Newer API, better maintained |
| 9 | XAdES C14N | Exclusive C14N only | Standard choice, lower complexity |

---

*Generated by Agent Team Builder — 2026-02-28*
