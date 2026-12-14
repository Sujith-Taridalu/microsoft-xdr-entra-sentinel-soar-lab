# Tenant and license preflight

## Observed 2026-08-01

The signed-in tenant was inspected without activating trials or changing
resources.

| Capability | Observed state | Project consequence |
|---|---|---|
| Microsoft Entra | Free plan | Audit and sign-in investigation are usable; premium identity controls cannot be claimed |
| Security defaults | Enabled | Baseline MFA and legacy-auth protections are active; do not disable them for testing |
| Tenant inventory | One external member; zero cloud-only lab users, groups, devices, or applications | Create dedicated synthetic assets before any test |
| Microsoft Sentinel | Existing workspace is accessible in the Defender portal | Identity analytics and SOAR can reuse the cost-capped workspace |
| Entra diagnostic settings | None | No Entra logs currently stream to Log Analytics |
| Sign-in export | Portal requires Entra P1 or P2 | `IDN-001` cannot be live in Sentinel until licensing is resolved |
| Entra ID P2 trial | Free-trial option is displayed | Eligible path for Identity Protection, premium reporting, and sign-in export; not activated |
| Defender portal | Existing Sentinel incident is accessible | Unified portal access is working |
| Defender trials page | Only a Purview trial was offered | Do not assume Defender for Endpoint/XDR eligibility |
| Defender for Endpoint | No active license was confirmed | Endpoint onboarding and Advanced Hunting remain gated |

No tenant identifier, subscription identifier, user object identifier, or
credential is stored in this repository.

## Live foundation update 2026-08-02

- Created one cloud-only standard user named `SOC Lab User 01` in the original
  Entra Free tenant.
- Created the assigned security group `SOC-LAB-IDENTITY-DETECTIONS` and added
  only the dedicated lab user.
- Assigned no administrative role to the lab user.
- The P2 activation attempt in this tenant did not complete because the Entra
  portal reported a stale authentication-token error.
- The diagnostic-setting form still displays the P1/P2 requirement for sign-in
  export. No diagnostic setting was saved, so there is no partial or misleading
telemetry claim.

## Tenant reconciliation 2026-08-08

- A Microsoft Entra ID P2 trial is active in a separate Microsoft 365 tenant
  labeled `Student`; 25 trial licenses were observed.
- That P2 identity tenant is not the tenant containing the existing Azure
  subscription and Sentinel workspace.
- The trial initially displayed a future paid conversion. On 2026-08-08, the
  renewal setting was changed to **Cancel on expiration** and the portal
  confirmed no paid subscription will start when the trial expires.
- Created one standard synthetic P2 user, assigned one of the 25 trial
  licenses, assigned no admin role, and placed the user in a dedicated security
  group that is not eligible for directory-role assignment.
- Created a separate non-role-assignable Azure-operator group containing only
  the recovery administrator. The synthetic detection user is not a member,
  and that operator group was later delegated Monitoring Contributor only at
  `rg-cross-siem-lab` through Azure Lighthouse.
- A bounded cross-tenant diagnostic session was validated on 2026-08-08. Only
  `AuditLogs` and `SignInLogs` were enabled, both tables became queryable in
  Sentinel, and the diagnostic setting was deleted after validation.
- The project therefore does not claim that the original tenant was upgraded,
  that the temporary telemetry route remains enabled, or that an analytics
  rule, incident, or SOAR response fired.
- The selected design keeps the two tenants separate and evaluates narrowly
  scoped Azure Lighthouse delegation for access to the existing Sentinel
  resource group. That resource-group-only boundary was deployed and verified;
  no subscription transfer occurred.

The generated one-time password, tenant and subscription identifiers, object
identifiers, and raw portal output are intentionally excluded.

## Implementation path A: use the current tenant now

Without a premium trial, use Entra Free plus the existing Sentinel workspace to build:

- a dedicated test identity;
- portal-based sign-in investigation and Sentinel audit-log collection;
- `IDN-002` role-assignment detection;
- incident enrichment and task creation through a Consumption Logic App;
- human-approved identity response and verified restoration.

This is sufficient for an audit-focused identity-SIEM-SOAR slice, but it does
not validate Sentinel sign-in detection, Identity Protection, Defender for
Endpoint, or Defender XDR.

## Implementation path B: use the dedicated Entra ID P2 lab tenant

The P2 trial is active in a second, dedicated Microsoft 365 tenant. Record its
start and expiry privately, disable renewal, assign licenses only to synthetic
lab users, and preserve recovery access. Connect it to the existing Sentinel
workspace only through a reviewed, minimum-scope cross-tenant design.

## Selected architecture gate

- Do not transfer the Azure subscription between tenants.
- Do not grant subscription-wide Owner or User Access Administrator merely to
  simplify a lab.
- If Azure Lighthouse is used, scope delegation to the lab resource group and
  select the least-privileged role that supports the required operation.
- Keep tenant IDs, subscription IDs, object IDs, and credentials in private
  runtime parameters; never commit them.
- Record rollback steps before delegation is deployed and remove the
  delegation during teardown.

## Implementation path C: add Defender XDR later

Microsoft's current lab guidance uses a Microsoft 365 E5 trial tenant and then
assigns an E5 license to the lab administrator. Trial availability depends on
eligibility and can require verification. If a legitimate trial is available:

1. provision it only after explicit approval;
2. record start and expiry dates privately;
3. use dedicated lab identities and a disposable endpoint;
4. validate Defender for Endpoint onboarding and Advanced Hunting;
5. remove the endpoint and disable recurring billing before the trial ends.

If the trial is unavailable, keep the identity/Sentinel/SOAR work live and mark
all Defender content as tested only against fixtures until a license is obtained.

## Official references

- [Access activity logs in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-access-activity-logs)
- [Configure Entra diagnostic settings](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-configure-diagnostic-settings)
- [Manage Microsoft Sentinel workspaces at scale with Azure Lighthouse](https://learn.microsoft.com/en-us/azure/lighthouse/how-to/manage-sentinel-workspaces)
- [Set up a Microsoft Defender XDR trial lab](https://learn.microsoft.com/en-us/defender-xdr/setup-m365deval)
- [Microsoft Defender XDR prerequisites](https://learn.microsoft.com/en-us/defender-xdr/prerequisites)
