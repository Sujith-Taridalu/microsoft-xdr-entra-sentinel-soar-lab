# SOAR safety model

## SOAR-001: automatic safe enrichment

Triggered when a Sentinel incident title begins with `LAB-` and the incident
contains a supported identity or device entity.

Allowed automatic actions:

1. add the tag `lab-auto-enriched`;
2. create analyst tasks from the case-specific checklist;
3. query recent activity for already-present entities;
4. add a structured comment with timestamps and data gaps;
5. assign or route the incident to the lab analyst.

Automatic enrichment must not change identity or endpoint state.

## SOAR-002: approval-gated response

The response workflow is manually invoked after the analyst records:

- the incident ID;
- affected test identity or disposable endpoint;
- evidence supporting containment;
- selected response action;
- approval timestamp and approver;
- rollback owner and deadline.

Allowed lab-only response actions:

- disable the dedicated test user;
- revoke the test user's sessions;
- isolate the disposable endpoint;
- release the endpoint or re-enable the user during cleanup.

## Fail-closed rules

- If the entity is not explicitly tagged as a lab asset, stop.
- If the incident lacks an approval record, stop.
- If a connector requests broader tenant permissions than documented, stop.
- If cleanup cannot be verified, mark the run failed and do not repeat it.
- AI may summarize evidence but cannot approve or execute containment.

## Measured timestamps

Record `incident_created_at`, `automation_started_at`, `tasks_created_at`,
`approval_recorded_at`, `response_started_at`, `response_completed_at`, and
`restoration_verified_at` in UTC. Report raw durations and sample counts; do not
claim MTTR improvement without a comparable baseline.

