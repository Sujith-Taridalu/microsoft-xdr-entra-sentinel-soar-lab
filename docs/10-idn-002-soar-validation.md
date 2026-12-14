# IDN-002 privileged-role validation

## Objective

Validate a fail-closed Sentinel detection for a temporary directory-role
assignment to one synthetic, non-admin lab identity, then prove that native
SOAR enriches the resulting incident without changing identity or device
state.

## Safety boundary

- Only the dedicated synthetic identity was in detection scope.
- Only `AuditLogs` was routed during this session.
- Directory Readers was the temporary test privilege.
- The role was removed at the source before waiting for SIEM delivery.
- The automation rule can tag the incident, set its status, and create analyst
  tasks; it has no playbook or disruptive response action.
- The Log Analytics workspace retained its 0.1 GB/day cap and the session
  remained inside the authorized 24-hour and US$1 ceilings.

## Source-side control results

The source audit log showed the authoritative Core Directory add and remove
operations in both controlled attempts. The first assignment was active for
552 seconds. Because it was generated soon after the diagnostic route was
created and did not appear downstream, one retry was performed after the route
had matured for more than an hour. The retry privilege was active for 376
seconds. The synthetic identity finished with zero active directory roles.

No third role assignment is permitted for this validation session. Repeating a
privileged action until the SIEM happens to receive it would add risk without
improving the quality of the test.

## Detection engineering decisions

The initial rule used a short event-time window. The live session exposed a
first-time Entra diagnostic-delivery delay, so the rule was changed to combine:

- a two-hour `TimeGenerated` lookback, which tolerates late delivery;
- a ten-minute `ingestion_time()` window, which prevents rediscovery of old
  assignments on every five-minute evaluation;
- exact Core Directory operation names, which exclude PIM request/completion
  workflow records from the assignment signal; and
- thirty-minute suppression, which prevents duplicate incidents while the same
  newly ingested record remains eligible.

This is an engineering result, not a successful detection claim. `IDN-002`
remains non-claimable until Sentinel contains the role event, the exact KQL
returns the expected positive, the removal-correlation benign control returns
zero, the High-severity incident receives safe SOAR enrichment, and teardown is
verified.

## Final result

At the final 2026-08-09 20:55 UTC checkpoint, Sentinel was queried with the
fixed authorized event window. It returned zero role-management records, zero
add records, and zero removal records. The test therefore did not reach the
detection, incident, or SOAR stages. `IDN-002` remains non-claimable.

This result separates the controls that passed from the objective that did not:

| Control | Result |
|---|---:|
| Authoritative source add records | 2 |
| Authoritative source removal records | 2 |
| Final active directory roles | 0 |
| Sentinel role-management records in the fixed retry window | 0 |
| `IDN-002` alerts | 0 |
| Incidents and SOAR executions | 0 |

Microsoft documents that first-time Entra diagnostic delivery can take
substantially longer than an ordinary log query refresh: the configuration
tutorial notes a typical 15-minute population delay, while the dedicated
latency reference warns that a new SIEM destination can take much longer to
begin receiving data. The session did not manufacture a passing result by
generating additional privileged events.

References: [configure Entra logs for Log
Analytics](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/tutorial-configure-log-analytics-workspace)
and [Microsoft Entra log
latency](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-log-latency).

## Teardown

- The safe automation rule was deleted.
- The `IDN-002` analytics rule was disabled and then deleted.
- The AuditLogs diagnostic setting was deleted, and Entra displayed **No
  diagnostic settings defined**.
- The synthetic identity remained at zero active roles.
- The route was active for less than 19.5 hours, inside the authorized 24-hour
  and US$1 boundaries.

Sanitized evidence: [`EVD-20260809-IDN-002-ATTEMPT-001.json`](../evidence/EVD-20260809-IDN-002-ATTEMPT-001.json).
