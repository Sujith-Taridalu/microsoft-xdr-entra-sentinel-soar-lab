# Cross-tenant Entra and Sentinel design

## Why this design exists

The Entra ID P2 trial and the existing cost-capped Microsoft Sentinel workspace
are in different tenants. The project must preserve that boundary and must not
claim that the original Entra Free tenant was upgraded.

The selected design keeps the P2 identity lab in its dedicated tenant and reuses
the existing Sentinel workspace through narrowly scoped Azure Lighthouse
delegation. It does not transfer the Azure subscription or merge the tenants.

## Security boundary

- Delegate only the Azure lab resource group, never the whole subscription.
- Use the least-privileged supported role for the required configuration.
- Do not grant Owner or User Access Administrator as a shortcut.
- Supply tenant, subscription, object, and resource identifiers only as private
  deployment parameters. Do not commit them or include them in screenshots.
- Preserve one recovery administrator outside simulated user actions.
- Record and test delegation removal before deploying it.
- Keep identity-test subjects and Azure operators in separate groups. The
  synthetic identity group receives no Azure management access.

Microsoft documents cross-tenant resource management through
[Azure Lighthouse](https://learn.microsoft.com/en-us/azure/lighthouse/) and
[Microsoft Sentinel workspace management with Azure Lighthouse](https://learn.microsoft.com/en-us/azure/lighthouse/how-to/manage-sentinel-workspaces).
Entra diagnostic settings can route activity logs to Log Analytics, including a
cross-tenant destination when the required delegation is in place; see
[Configure Entra diagnostic settings](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-configure-diagnostic-settings).

## Fail-closed detection scope

The Sentinel analytics rules use a watchlist named `lab-identity-scope`. Its
`SearchKey` contains only normalized synthetic lab user principal names. Both
identity detections use an inner lookup, so an empty or missing lab identity
scope produces no alerts instead of evaluating unrelated identities.

The watchlist is created only after the P2 lab identity exists. It must never
contain a personal, employer, school, friend, or production account.

## Deployment gates

1. Confirm the P2 trial remains set to **Cancel on expiration** before every
   live phase; the 2026-08-08 verification passed.
2. Confirm the signed-in work account belongs to the P2 tenant and separately
   confirm the Azure subscription tenant.
3. Review the exact Azure resource group and delegated role with the operator.
4. Prepare rollback and teardown commands before deploying the delegation.
5. Create one standard synthetic P2 user and add only that identity to the
   `lab-identity-scope` watchlist.
6. Route only `AuditLogs` and `SigninLogs`; keep retention and ingestion bounded.
7. Validate one positive and one benign control per rule, then sanitize evidence.
8. Remove the delegation and telemetry path when the trial phase ends.

## Current validation state

- P2 trial observed: yes, in a separate tenant.
- Renewal safely disabled: verified 2026-08-08; trial cancels at expiration.
- P2 synthetic identity: created with one P2 license and no admin role.
- P2 security group: created, one synthetic member, not role assignable.
- P2 Azure-operator group: created with only the recovery administrator and
  used for the resource-group-only Monitoring Contributor delegation.
- Cross-tenant delegation: deployed and validated 2026-08-08 at
  `rg-cross-siem-lab` only with Monitoring Contributor.
- Managing-tenant boundary check: exactly one resource group visible; billing
  data access denied.
- Entra logs queryable in Sentinel: validated 2026-08-08 in a temporary session.
  Exactly `AuditLogs` and `SignInLogs` were enabled. The final post-ingestion
  query returned five audit records and five sign-in records; the route was
  then deleted.
- Fail-closed watchlist: validated at one item and one distinct synthetic
  identity; public IaC contains no real UPN.
- `IDN-001` live result: validated in a later bounded session. The positive
  control produced one exact KQL result and the benign control produced zero;
  a separate retest reduced unexpected duplicate incidents from one to zero.
- `SOAR-001` incident enrichment: validated with native Sentinel actions that
  set the case active, added `LAB-AUTO-ENRICHED`, and created two analyst tasks.
  No playbook or disruptive identity/device action ran.
- `IDN-002` live result: source add/remove and rollback controls passed in a
  separate AuditLogs-only session, but the authoritative events did not reach
  Sentinel. The final fixed-window query returned zero role-management records,
  so no detection, incident, or SOAR result is claimed. The identity finished
  with zero active roles, and the temporary route and both Sentinel rules were
  deleted.

These remain targets, not resume claims.

## Prepared delegation boundary

The repository now contains a parameterized Azure Lighthouse template under
`infrastructure/lighthouse/`. If separately approved, it will delegate only
the existing `rg-cross-siem-lab` resource group to the dedicated P2 operator
group with the built-in **Monitoring Contributor** role. It does not grant
Owner, User Access Administrator, or subscription-wide access.

The earlier Log Analytics Contributor proposal was withdrawn before deployment:
that built-in role now contains a `DataActions` permission, and current Azure
Lighthouse authorizations do not support roles with `DataActions`. Monitoring
Contributor is the corrected proposal and requires its own explicit approval.

The Lighthouse evidence proves the delegation boundary. Separate sanitized
telemetry and detection evidence records prove the bounded route, watchlist
scope, live `IDN-001` alerting, safe SOAR enrichment, and teardown. `IDN-002`
remains non-claimable; its separate evidence record preserves the successful
source rollback, failed downstream-delivery result, and complete cleanup.
