# Microsoft Defender XDR, Entra ID & Sentinel SOAR Lab

> Status: Phase 1 identity detection and safe SOAR are validated. A Microsoft
> Entra ID P2 trial is active in a dedicated Microsoft 365 lab tenant, while the
> cost-capped Microsoft Sentinel workspace remains in the original Azure
> tenant. Resource-group-only Azure Lighthouse, bounded cross-tenant Entra
> telemetry, the fail-closed synthetic-identity watchlist, `IDN-001`, and native
> Sentinel incident enrichment were tested live. The temporary log route,
> analytics rule, and automation rule were deleted after evidence capture.
> Defender for Endpoint/XDR and disruptive containment remain license-gated or
> intentionally untested.

This project demonstrates an identity-and-endpoint SOC workflow across
Microsoft Entra ID, Microsoft Defender XDR, and Microsoft Sentinel SOAR. It is
deliberately separate from the Cross-SIEM project: that repository
proves Wazuh/Sentinel detection parity, while this one focuses on investigation,
identity security, XDR correlation, and human-governed SOAR.

## Validated portfolio results

| Test or control | Measured result |
|---|---:|
| Isolated failed sign-in benign control | 0 detection rows |
| Three failures inside ten minutes | 1 exact KQL result |
| Baseline event-to-alert latency | 108.264 seconds |
| Native Sentinel SOAR | 1 tag, status update, 2 analyst tasks |
| Unexpected duplicate incidents | 1 before tuning, 0 after suppression |
| Automatic identity or device changes | 0 |
| Validated measured runs | 3 |
| Repository contract tests | 24 |

Start with the
[`IDN-001 analyst case`](incident-cases/IDN-001-REPEATED-FAILED-SIGNINS.md),
then use the [`portfolio walkthrough`](docs/11-portfolio-walkthrough.md) for a
short interview-ready explanation. Every number above traces to sanitized,
hash-verified evidence; planned and license-gated work is kept separate.

## Portfolio question

Can a small, controlled Microsoft cloud lab detect identity and endpoint
behaviors, turn them into useful incidents, enrich those incidents
automatically, and execute reversible response only after analyst approval?

## Architecture and trust boundaries

```mermaid
flowchart LR
    subgraph P2["Tenant A - Entra ID P2 lab"]
        ID["Synthetic identities"] --> IDLOG["SigninLogs and AuditLogs"]
        IDLOG --> ROUTE["Bounded diagnostic route"]
    end
    subgraph AZ["Tenant B - existing Azure lab"]
        OPS["P2 operator group"] -. management .-> DELEGATE["Azure Lighthouse - one resource group"]
        DELEGATE -. Monitoring Contributor .-> SENTINEL["Microsoft Sentinel"]
        ROUTE -->|telemetry| LAW["Cost-capped Log Analytics"]
        LAW --> SENTINEL
        WATCHLIST["One-identity fail-closed watchlist"] --> SENTINEL
    end
    WIN["Disposable Windows endpoint"] --> MDE["Defender for Endpoint - license gated"]
    MDE --> XDR["Microsoft Defender XDR"]
    XDR --> SENTINEL
    SENTINEL --> INCIDENT["Correlated incident"]
    INCIDENT --> AUTO["Sentinel automation rule"]
    AUTO --> SAFE["Native SOAR: tag, status, analyst tasks"]
    SAFE --> APPROVAL{"Analyst approval"}
    APPROVAL -->|Identity case| IDRESP["Disable lab user / revoke sessions"]
    APPROVAL -->|Endpoint case| EDRRESP["Isolate lab endpoint"]
    IDRESP --> VERIFY["Verify, restore, document"]
    EDRRESP --> VERIFY

    classDef validated fill:#d1fae5,stroke:#047857,color:#064e3b;
    classDef planned fill:#fef3c7,stroke:#b45309,color:#78350f;
    classDef retired fill:#e5e7eb,stroke:#4b5563,color:#111827;
    class ID,IDLOG,OPS,DELEGATE,LAW,SENTINEL,WATCHLIST,INCIDENT,AUTO,SAFE validated;
    class ROUTE retired;
    class WIN,MDE,XDR,APPROVAL,IDRESP,EDRRESP,VERIFY planned;
```

The solid telemetry path and dashed Azure Lighthouse management path are
different on purpose: Lighthouse constrained cross-tenant administration; it
did not transport Entra events. Editable sources:
[`target architecture`](architecture/xdr-identity-soar-architecture.mmd) and
[`validated IDN-001 flow`](architecture/idn-001-validated-flow.mmd).

## Investigation roadmap

| Case | Detection | Current status | Response boundary |
|---|---|---|---|
| Repeated failed sign-ins | `IDN-001` in Sentinel | **Validated** | Native enrichment and analyst tasks; no account action |
| Directory role assignment | `IDN-002` in Sentinel | **Planned** - source controls passed but events did not arrive downstream | Verify actor, target, role, approval, and rollback |
| Suspicious PowerShell | `EDR-001` in Defender XDR | **License gated** | Collect or isolate only after approval; release afterward |
| Identity plus endpoint | `XDR-001` correlation | **License gated** | One incident, unified timeline, approval-gated containment |

A row becomes `validated` only after a positive test, a benign control, a
sanitized evidence record, and cleanup all pass repository checks.

## Definition of done

| Gate | Required evidence | Status |
|---|---|---|
| Tenant | Dedicated lab users, least privilege, security baseline, and sanitized tenant record | Validated for Phase 1 |
| Identity telemetry | Entra audit and sign-in records queryable in Sentinel | Validated in bounded sessions; route retired |
| Endpoint telemetry | Disposable device healthy in Defender for Endpoint | License gated |
| Identity detection | Positive, benign, and duplicate-suppression controls | `IDN-001` validated; `IDN-002` not validated (events never reached Sentinel) |
| Incidents | Completed identity, endpoint, and combined case reports | Identity case complete |
| SOAR | Live incident enrichment and analyst tasks | `SOAR-001` validated |
| Approval | Asset state cannot change without explicit human approval | Contract validated; disruptive action untested |
| Governance | Cost ceiling, teardown, redaction, evidence hashes, and CI | Validated for Phase 1 |

## Honest current state

- Original Azure tenant: **Entra Free**, security defaults enabled, with one
  standard lab user and one assigned lab group created during preflight.
- Dedicated Microsoft 365 lab tenant: **Entra ID P2 trial active with 25 trial
  licenses observed**. On 2026-08-08, Microsoft confirmed the trial is set to
  cancel at expiration and will not start a paid subscription.
- The P2 tenant and existing Azure/Sentinel tenant are separate. This project
  does not claim that the original Entra Free tenant was upgraded.
- Sentinel: **available** through the existing cost-capped Azure workspace.
- Azure Lighthouse: **validated** at `rg-cross-siem-lab` only with Monitoring
  Contributor assigned to the dedicated P2 operator group. The managing tenant
  saw one delegated resource group and Azure denied billing data access.
- Cross-tenant Entra `SigninLogs` and `AuditLogs` routing: **validated in
  bounded sessions and retired after each**. After the initial ingestion check, Sentinel
  contained five sign-in records and five audit records; two failed sign-ins
  matched the one-identity watchlist. A later, separately authorized session
  validated `IDN-001` and was also removed.
- One standard synthetic identity now exists in the P2 tenant with one P2
  license, no admin role, and membership in a dedicated non-role-assignable
  security group. Its UPN remains private. The fail-closed Sentinel watchlist
  was deployed through parameterized ARM and validated at one item and one
  distinct identity.
- Defender for Endpoint/XDR licensing: **not yet available in this tenant**.
- Defender portal trial inventory: **no Defender XDR trial offered during the
  2026-08-01 preflight**.
- `IDN-001`: **validated live**. One isolated failure returned zero detection
  rows; three failures inside ten minutes returned one exact KQL result. The
  original measured event-to-alert latency was 108.264 seconds. A separate
  suppression-control run kept the query positive through the next eligible
  five-minute evaluation while Sentinel remained at one alert and one incident,
  reducing unexpected duplicate incidents from one to zero.
- `SOAR-001`: **validated live with native Sentinel actions**. It set Active
  status, added `LAB-AUTO-ENRICHED`, and created two analyst tasks without a
  playbook or disruptive action. The suppression-control run separately
  re-verified the tag, status change, and automatic alert-to-incident
  correlation.
- Tuning outcome: **one unexpected duplicate incident** in the original run was
  retained as the baseline finding. Thirty-minute rule suppression was then
  live re-tested and eliminated the duplicate without hiding the qualifying
  signal.
- `IDN-002`: **source and rollback controls passed; downstream validation did
  not pass**. Directory Readers was assigned and removed twice under the
  approved procedure; the mature-route retry kept privilege active for 376
  seconds and the identity finished with zero active roles. A final fixed-window
  query returned zero role-management, add, and removal records. No `IDN-002`
  alert, incident, SOAR, or latency result is claimed. The automation rule,
  analytics rule, and AuditLogs route were deleted inside the authorized
  session.

See [`docs/01-tenant-license-preflight.md`](docs/01-tenant-license-preflight.md)
and [`docs/07-cross-tenant-sentinel-design.md`](docs/07-cross-tenant-sentinel-design.md)
for the reconciled tenant and telemetry design. The measured, sanitized session
record is in [`docs/08-entra-telemetry-validation.md`](docs/08-entra-telemetry-validation.md).
The live privileged-role procedure and its current evidence gate are documented
in [`docs/10-idn-002-soar-validation.md`](docs/10-idn-002-soar-validation.md).
The completed analyst narrative is
[`incident-cases/IDN-001-REPEATED-FAILED-SIGNINS.md`](incident-cases/IDN-001-REPEATED-FAILED-SIGNINS.md).

## Repository map

```text
architecture/       Architecture and trust boundaries
automation/         SOAR workflow contracts and approval controls
data/               Source-of-truth registries
detections/         Sentinel and Defender Advanced Hunting KQL
docs/               Scope, preflight, telemetry, cost, and learning notes
evidence/           Sanitized evidence index and future measured artifacts
incident-cases/     Validated analyst case and reusable template
simulations/        Safe positive/benign procedures and cleanup requirements
scripts/            Repository validation and metric generation
tests/              Contract tests that reject unsupported claims
watchlists/          Public schema and private watchlist-generation guidance
infrastructure/      Parameterized Azure Lighthouse deployment and rollback
```

## Safety and integrity

- Use only dedicated lab accounts and disposable devices owned by the author.
- Never test against employers, schools, friends, public targets, or real user
  identities.
- Never commit tenant IDs, subscription IDs, credentials, tokens, private IP
  mappings, raw sign-in logs, or unredacted screenshots.
- Automatic steps may tag, assign, create tasks, add comments, and enrich.
- Account disablement, session revocation, password reset, or device isolation
  requires a human approval record and a tested rollback path.
- A target is never presented as a result. Resume metrics come only from
  validated evidence.

## Next implementation checkpoint

1. Preserve the completed Phase 1 identity case and keep `IDN-002`
   non-claimable. A future retry must first prove fresh AuditLogs delivery.
2. Obtain a legitimate Defender for Endpoint evaluation or license and onboard
   one disposable supported Windows endpoint.
3. Validate `EDR-001` with Microsoft-safe positive and benign controls, write
   the endpoint case, and only then attempt `XDR-001` correlation.
4. Keep all identity and endpoint containment behind explicit analyst approval
   with a tested restoration path.
