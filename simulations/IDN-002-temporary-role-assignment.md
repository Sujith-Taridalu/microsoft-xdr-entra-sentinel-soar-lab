# IDN-002 temporary role assignment

## Preconditions

- Dedicated lab user with no administrative role.
- Current role assignments exported privately.
- Approval and rollback owner recorded before the change.

## Positive test

Assign the least-privileged directory role that produces the required audit
record (planned: Directory Readers) to the lab user. Record the exact UTC time
and correlation identifier, then confirm the event appears in `AuditLogs`.
Remove the role as soon as the source audit record exists; do not leave the
privilege active while waiting for downstream SIEM ingestion.

The scheduled Sentinel rule uses a two-hour event lookback, a ten-minute
ingestion-time window, and a five-minute frequency because cross-tenant Entra
diagnostic delivery can exceed ten minutes. Thirty-minute suppression prevents
the same newly ingested assignment from creating repeated incidents on
subsequent evaluations.

## Benign control and cleanup

Remove the same role during the same session. The add-only detection should not
classify the approved removal as a positive. Verify the removal audit record is
present, scope the add-only query to that removal correlation privately, and
expect zero positive rows. Finally, verify the user's active-role count matches
the pre-test export.
