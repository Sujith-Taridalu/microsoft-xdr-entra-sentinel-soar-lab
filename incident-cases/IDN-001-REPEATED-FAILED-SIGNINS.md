# Incident case: IDN-001 repeated failed sign-ins

## Executive summary

This case tested whether a Microsoft Sentinel rule could identify a short
cluster of failed sign-ins for one authorized synthetic identity without
alerting on an isolated failure. The benign control produced no detection. The
positive control produced one exact KQL result, a Medium-severity Sentinel
incident, and safe native automation that added a lab tag, changed the incident
to In progress, and created two investigation tasks.

The first scheduled deployment also exposed a duplicate-incident problem. I
kept that failure in the evidence, enabled 30-minute suppression, and ran a
second live control. The qualifying signal remained present while the number of
unexpected duplicate incidents fell from one to zero.

## Scope and hypothesis

- Detection: `IDN-001` v0.3.0
- Platform: Microsoft Entra ID, Log Analytics, and Microsoft Sentinel
- ATT&CK mapping: T1110 - Brute Force
- Identity scope: one dedicated, non-admin synthetic identity
- Positive condition: at least three failed sign-ins inside ten minutes
- Benign control: one isolated failed sign-in
- Response boundary: enrich and triage only; do not modify the identity
- Evidence:
  - [`EVD-20260808-IDN-001-SOAR-001`](../evidence/EVD-20260808-IDN-001-SOAR-001.json)
  - [`EVD-20260809-IDN-001-SUPPRESSION-001`](../evidence/EVD-20260809-IDN-001-SUPPRESSION-001.json)

The working hypothesis was that a fail-closed watchlist plus a thresholded KQL
query would preserve the meaningful cluster while rejecting an ordinary
single-attempt mistake.

## Detection logic

The rule:

1. loads the private `lab-identity-scope` watchlist;
2. normalizes identities to lowercase;
3. uses an inner lookup so identities outside the approved scope cannot match;
4. filters unsuccessful `SigninLogs` records;
5. groups failures over ten minutes; and
6. alerts only when the count reaches three.

The deployable query is
[`IDN-001-repeated-failed-signins.kql`](../detections/sentinel/IDN-001-repeated-failed-signins.kql).

## Evidence timeline

All times are UTC. Identifiers, IP addresses, and raw logs are intentionally
excluded from the public case.

| Time | Source | Observation | Evidence |
|---|---|---|---|
| 2026-08-08 21:34:50 | Entra / Sentinel | One scoped failed sign-in produced zero detection rows | `EVD-20260808-IDN-001-SOAR-001` |
| 2026-08-08 21:51:39 | Entra | First event in the three-failure positive cluster | `EVD-20260808-IDN-001-SOAR-001` |
| 2026-08-08 21:55:04 | Entra | Final qualifying event in the positive cluster | `EVD-20260808-IDN-001-SOAR-001` |
| 2026-08-08 21:56:52 | Sentinel | Alert created 108.264 seconds after the final qualifying event | `EVD-20260808-IDN-001-SOAR-001` |
| 2026-08-08 21:57:09 | Sentinel | First Medium-severity incident created 17.428 seconds after the alert | `EVD-20260808-IDN-001-SOAR-001` |
| Baseline review | Sentinel | The next scheduled evaluation created one unexpected duplicate incident | `EVD-20260808-IDN-001-SOAR-001` |
| 2026-08-09 00:39-00:58 | Sentinel | A separate suppression control preserved the positive query and held the result at one alert and one incident | `EVD-20260809-IDN-001-SUPPRESSION-001` |

## Triage and analyst decision

The alert behavior was consistent with the rule: one isolated failure did not
match, while the authorized three-event sequence did. The affected identity
was in the synthetic watchlist, and the activity occurred inside the approved
test window. There was no evidence in this bounded test that a real account or
device was compromised.

Disposition: **benign positive - authorized synthetic activity**.

In a production investigation, I would also compare source location and device
history, successful sign-ins after the failures, MFA outcomes, risky-user
signals, and related endpoint activity before deciding whether containment was
justified. Those checks are investigation guidance, not claims about this lab
run.

## SOAR activity

The incident-triggered Sentinel automation rule performed only reversible
workflow enrichment:

- added the `LAB-AUTO-ENRICHED` tag;
- changed the incident to In progress;
- created `Validate synthetic identity scope` and `Review failed sign-in
  context` tasks; and
- executed no Logic App and no identity or device action.

The contract explicitly prohibited account disablement, session revocation,
password reset, device isolation, and resource deletion. This preserved a human
decision point between detection and containment.

## Tuning decision

The original five-minute schedule could rediscover the same ten-minute signal.
That produced one unexpected duplicate incident. I treated this as a detection
engineering defect, enabled 30-minute suppression, and repeated the live test.

The tuned run showed:

- one KQL result for each controlled cluster;
- the positive condition still present at the next eligible evaluation;
- one distinct alert and one distinct incident; and
- zero unexpected duplicates, down from one in the baseline.

This is a single-lab tuning result, not a claim of an enterprise-wide reduction
rate.

## Response, recovery, and cleanup

No disruptive response was appropriate for an authorized benign positive. The
incidents were closed with the lab disposition. After each session, the
analytics rule was disabled and deleted, the automation rule was deleted, and
the Entra diagnostic setting was removed. The post-test portal state showed no
diagnostic settings defined.

## Supported claims

This case supports the following statements:

- one isolated failed sign-in produced zero detection rows;
- three failed sign-ins inside ten minutes produced one exact KQL result;
- the baseline event-to-alert latency was 108.264 seconds;
- safe native SOAR added one tag, changed status, and created two analyst tasks;
- suppression reduced unexpected duplicate incidents from one to zero in the
  controlled re-test; and
- no automatic identity or device state change occurred.

It does not support production MTTR, enterprise false-positive rates, Defender
for Endpoint telemetry, automated containment, or successful `IDN-002`
privileged-role detection.
