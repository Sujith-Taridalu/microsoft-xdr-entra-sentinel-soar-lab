# Bounded Entra telemetry validation

## Objective

Prove that synthetic identity activity from the dedicated Entra ID P2 lab
tenant can reach the existing Microsoft Sentinel workspace without leaving a
persistent or broadly scoped diagnostic route.

## Authorized boundary

- Synthetic lab identities only.
- `AuditLogs` and `SignInLogs` only.
- Maximum route duration: 24 hours.
- Maximum additional Azure ingestion cost: US$1.
- Disable the diagnostic setting after validation.

## Guardrails verified before routing

- Log Analytics daily cap: 0.1 GB/day.
- Workspace retention: 30 days.
- No other Entra log categories selected.
- No Event Hub, Storage Account, or partner destination selected.
- Fail-closed watchlist contained one item and one distinct synthetic identity.

## Sanitized results

The final post-ingestion Sentinel query returned:

| Control | Result |
|---|---:|
| `SigninLogs` records | 5 |
| `AuditLogs` records | 5 |
| Watchlist items | 1 |
| Distinct watchlist identities | 1 |
| Failed sign-ins matching the watchlist | 2 |

The results validate the cross-tenant telemetry path and identity scope. They
do not validate the `IDN-001` threshold of three failed sign-ins. No directory
role was assigned, so `IDN-002` was not tested. No analytics rule, incident,
Logic App, automated enrichment, or containment action was deployed or claimed.

## Teardown and cost statement

The diagnostic setting was deleted after validation, and the Entra portal was
reopened to confirm that no diagnostic settings remained. The first route was
active for about 74 minutes, inside the authorized 24-hour window. Azure had
not yet published an exact identity-ingestion charge at evidence-record time,
so the repository makes no exact cost claim; the verified 0.1 GB/day cap and
the narrow session boundary remained in place.

The public evidence record excludes user principal names, tenant and
subscription identifiers, object identifiers, IP addresses, raw logs, and
screenshots.
