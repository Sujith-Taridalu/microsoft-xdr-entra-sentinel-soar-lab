# Project charter

## Objective

Build and validate a small Microsoft security operations environment that joins
identity and endpoint signals, produces actionable incidents, automates safe
enrichment, and requires an analyst decision before containment.

## Why this is a separate project

The Cross-SIEM Windows project proves telemetry engineering and equivalent
detection logic across Wazuh and Sentinel. This project adds a different hiring
signal: Microsoft-native identity, EDR/XDR investigation, and SOAR operations.

## In scope

- Microsoft Entra lab identities, authentication, audit logs, MFA baseline, and
  least-privilege role changes.
- Microsoft Sentinel detections, incidents, automation rules, and Logic Apps.
- Defender for Endpoint/XDR only after a legitimate license or trial is active.
- Safe positive tests, labeled benign controls, case reports, and cleanup.
- Human approval for disruptive account or endpoint actions.
- Azure cost and evidence governance.

## Out of scope

- Production identities, devices, or data.
- Credential theft, persistence, destructive malware, phishing real users, or
  tests against systems not owned by the author.
- Defender for Identity claims without a licensed sensor and domain controller.
- PIM, Identity Protection, Conditional Access, or risky-user claims while the
  tenant remains Entra Free.
- Autonomous containment.
- Enterprise-scale or production-MTTR claims from a one-user lab.

## Claim boundary

Files labeled `planned` or `draft` show engineering preparation. They are not
resume evidence. Only rows labeled `validated`, backed by a public evidence ID
and passing tests, can support a result claim.

