# Detection and case plan

## IDN-001: repeated failed sign-ins

Status: live detection and safe SOAR validated on 2026-08-08. The first
deployment produced one duplicate incident on the next scheduled run; the
30-minute suppression window added in v0.3.0 was live-validated on 2026-08-09
([`EVD-20260809-IDN-001-SUPPRESSION-001`](../evidence/EVD-20260809-IDN-001-SUPPRESSION-001.json)).

- Source: `SigninLogs`.
- Positive: three controlled failures for one dedicated lab account inside ten
  minutes.
- Benign control: one isolated failure for the same lab account.
- Required fields: user, application, IP, result code, first/last timestamp.
- Tuning question: does the rule exclude an isolated typo while retaining the
  controlled cluster?
- ATT&CK: T1110 (Brute Force), with lab wording that does not claim a real attack.

## IDN-002: privileged role assignment

Status: not yet validated. Source-side add/remove records and cleanup passed on
2026-08-09, but the role events never reached Sentinel, so v0.3.0 (late-arrival
safe) is untested end to end. See
[`10-idn-002-soar-validation.md`](10-idn-002-soar-validation.md).

- Source: `AuditLogs` with `RoleManagement` activity.
- Positive: approved temporary assignment of Directory Readers to the test user.
- Benign control: the corresponding approved removal event.
- Required fields: initiating actor, target user, role, operation, result, time.
- ATT&CK: T1098.003 (Additional Cloud Roles).

## EDR-001: suspicious PowerShell

- Source: Defender `DeviceProcessEvents`.
- License gate: Defender for Endpoint Plan 2 or eligible trial.
- Positive: harmless encoded PowerShell that writes a unique lab marker.
- Benign control: a normal PowerShell command without suspicious flags.
- Required fields: device, account, process, command-line indicators, parent,
  report ID, time.
- ATT&CK: T1059.001 (PowerShell).

## XDR-001: identity and endpoint correlation

- Sources: `SigninLogs` and `DeviceProcessEvents`.
- Positive: the labeled identity event followed by the labeled endpoint event
  for the same lab account inside a bounded window.
- Benign control: unrelated accounts or activity outside the correlation window.
- Output: a single case timeline with identity and device entities.

## Acceptance rules

Each detection must have at least one valid positive run and one valid benign
run, zero unexpected matches after tuning, an incident/case when applicable,
and a verified cleanup record. One sample is reported as one sample; percentages
are not used until the sample size makes them meaningful.
