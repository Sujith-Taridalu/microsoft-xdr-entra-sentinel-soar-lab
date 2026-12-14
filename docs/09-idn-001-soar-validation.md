# IDN-001 and SOAR-001 live validation

## What was tested

The test used one dedicated, non-admin synthetic identity from the private
`lab-identity-scope` watchlist. Entra routed only `SignInLogs` and `AuditLogs`
to the cost-capped Sentinel workspace. The public record contains no user,
tenant, subscription, object, or IP identifiers.

## Measured result

| Control | Result |
|---|---:|
| Isolated failed sign-in | 1 scoped failure, 0 detection rows |
| Positive cluster | 3 scoped failures inside 10 minutes |
| Exact IDN-001 KQL | 1 result row |
| Event-to-alert latency | 108.264 seconds |
| Alert-to-first-incident latency | 17.428 seconds |
| Incident severity | Medium |
| Automatic tag | `LAB-AUTO-ENRICHED` |
| Analyst tasks created | 2 |
| Automatic disruptive actions | 0 |

The automation rule set the lab incident to Active, added the tag, and created
the tasks `Validate synthetic identity scope` and `Review failed sign-in
context`. No Logic App was required for these native Sentinel SOAR actions.

## Tuning finding

The positive query remained true on the next five-minute schedule, so the
initial portal configuration created two incidents instead of one. This is
recorded as one unexpected duplicate, not hidden as a successful single-case
result.

## Suppression re-test

The 30-minute suppression change was then deployed in a separately authorized,
short-lived route window. Two clusters of three synthetic failures were used.
The exact `IDN-001` query returned one row for each cluster, including during
the later eligible five-minute evaluation. Sentinel nevertheless remained at
one distinct alert and one distinct incident. The unexpected duplicate count
therefore changed from one in the baseline run to zero in the tuned run.

The retest also re-verified the `LAB-AUTO-ENRICHED` tag, automated status
change, alert-to-incident correlation, Medium severity, and absence of any
automatic identity or device state change. The two analyst tasks remain proven
by the original live run; they were configured but were not independently
re-counted during this suppression-focused retest.

## Cleanup

After each session, the analytics rule was disabled and deleted, the automation
rule was deleted, and synthetic incidents were closed as benign positive. The
Entra diagnostic setting was also deleted; after the suppression retest, the
Entra portal again showed `No diagnostic settings defined`. The exact Azure
charge was not yet available, so no exact cost is claimed.
