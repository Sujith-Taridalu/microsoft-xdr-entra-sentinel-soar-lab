# Portfolio walkthrough

## The 90-second version

I built a two-tenant Microsoft identity detection lab because my Entra ID P2
trial and existing Azure subscription were in separate tenants. I constrained
management access to one Azure resource group through Azure Lighthouse and
routed only the authorized Entra log categories to a cost-capped Sentinel
workspace during short validation windows.

For the first detection, I used a one-identity watchlist so the KQL rule failed
closed. One failed sign-in returned no detection, while three failures inside
ten minutes returned one result and created a Medium incident. Sentinel then
added a lab tag, set the incident to In progress, and created two analyst tasks
without changing the user or a device.

The first schedule produced a duplicate incident. I kept that failure in the
evidence, added 30-minute suppression, and re-tested it live. The signal stayed
positive while unexpected duplicates changed from one to zero. Everything was
then torn down, and public evidence was sanitized and hash-verified.

## What I would show an interviewer

1. [`README.md`](../README.md) for the trust boundaries and validated-results table.
2. [`IDN-001 incident case`](../incident-cases/IDN-001-REPEATED-FAILED-SIGNINS.md) for the analyst workflow.
3. [`IDN-001 KQL`](../detections/sentinel/IDN-001-repeated-failed-signins.kql) for the detection logic.
4. [`Sentinel deployment template`](../infrastructure/sentinel/idn-001-soar.arm.json) for repeatability and SOAR controls.
5. [`Sanitized evidence index`](../evidence/index.csv) for traceability.
6. [`Contract tests`](../tests/test_project_contracts.py) for claim and safety enforcement.

## Design questions I can answer

### Why use an inner watchlist lookup?

It makes the detection fail closed. If the private scope list is empty or the
identity is not explicitly authorized, the query returns no match.

### Why did one event not alert?

The rule was intended to detect a short failure cluster, not every password
mistake. The threshold and benign control demonstrated that distinction.

### Why was suppression necessary?

The five-minute schedule evaluated a ten-minute lookback. Without suppression,
the same qualifying cluster could be selected again. The first run exposed that
behavior, and the second run verified the correction.

### Why not automatically disable the user?

A threshold match alone is not enough evidence to justify a disruptive action.
The automation enriched the case and created repeatable triage tasks while
leaving containment behind a human approval gate.

### What did Azure Lighthouse do?

It provided resource-group-scoped cross-tenant management access. It did not
carry the event data. Entra diagnostic settings handled the telemetry route to
the Log Analytics workspace.

### What failed?

`IDN-002` did not arrive in Sentinel even though the source add/remove events
and rollback were verified. I stopped after the authorized attempts, removed
the route and rules, and kept the detection non-claimable. That result is useful
for discussing ingestion health and evidence boundaries, but it is not a
successful detection metric.

## Current boundaries

- `IDN-001` and `SOAR-001` are validated.
- `IDN-002` remains planned because downstream delivery did not pass.
- Defender `EDR-001` and cross-domain `XDR-001` remain license-gated.
- No production identities, endpoint isolation, session revocation, or
  autonomous containment were used.
