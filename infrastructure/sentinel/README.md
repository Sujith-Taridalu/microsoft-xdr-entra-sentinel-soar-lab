# Sentinel identity infrastructure

`identity-watchlist.arm.json` deploys the `lab-identity-scope` watchlist used by
`IDN-001` and `IDN-002`. The template contains no real user principal name. The
dedicated synthetic identity is supplied through the secure
`syntheticUserPrincipalName` parameter only when the template is deployed.

The watchlist is deliberately fail closed: both identity detections use an
inner lookup, so a missing or empty watchlist produces no match instead of
broadening the rules to unrelated users.

The watchlist API requires a non-empty `rawContent` value for a local source.
The template therefore imports exactly one CSV data row and does not create a
second explicit `watchlistItems` resource. `UserPrincipalName` is the item
search key; Sentinel exposes its normalized value through the generated
`SearchKey` column consumed by the KQL. The queries also deduplicate that
dimension before the fail-closed lookup as a defensive control. The real UPN is
a `secureString` deployment parameter and is not stored in this repository,
deployment outputs, or public evidence.

## IDN-001 analytics and SOAR deployment

`idn-001-soar.arm.json` deploys two tightly coupled Sentinel resources:

1. A scheduled `IDN-001` rule that queries only identities in
   `lab-identity-scope`, requires three failed sign-ins in ten minutes, creates
   a Medium-severity incident, and maps the account entity.
2. A time-bounded native Sentinel automation rule that applies the
   `LAB-AUTO-ENRICHED` tag, changes the lab incident to Active, and creates two
   analyst investigation tasks.

The automation rule contains no playbook call and cannot perform disruptive
identity, endpoint, or resource actions. This is the project's safe SOAR v0.1
control plane. A Logic App remains a later enrichment phase and requires a
separate cost and permission review.

The first live portal validation showed that the five-minute schedule could
create a second incident while the same three-failure cluster remained inside
the ten-minute query window. The template therefore enables 30-minute rule
suppression. A later live retest kept the qualifying KQL condition true through
the next eligible evaluation while Sentinel remained at one alert and one
incident, reducing unexpected duplicate incidents from one to zero.

## IDN-002 privileged-role deployment

`idn-002-soar.arm.json` pairs a High-severity role-assignment rule with the
same non-disruptive native automation pattern. The rule uses exact Core
Directory operation names so the PIM request/completion records do not create
duplicate signals. It also combines a two-hour event lookback with a
ten-minute ingestion-time window at five-minute frequency because the bounded
cross-tenant `AuditLogs` route can deliver records long after the source event.
The associated SOAR rule
adds `LAB-AUTO-ENRICHED`, sets the incident Active, and creates approval and
rollback-verification tasks; it cannot alter an identity or device.

The rule IDs are public project identifiers, not tenant or object identifiers.
The automation rule expires automatically at the parameterized UTC timestamp.
After testing, delete both rules or disable them before removing the temporary
Entra diagnostic route.
