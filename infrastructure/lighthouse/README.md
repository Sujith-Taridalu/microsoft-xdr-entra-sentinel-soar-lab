# Azure Lighthouse deployment gate

This package reproduces one cross-tenant Azure Lighthouse delegation validated
on 2026-08-08. Repository tests do not deploy it, and it is not evidence of
live identity telemetry.

## Exact proposed access

- Target: only `rg-cross-siem-lab` in the existing Azure lab subscription.
- Principal: the dedicated P2 group `SOC-LAB-AZURE-OPERATORS-P2`.
- Role: built-in **Monitoring Contributor**.
- Excluded: subscription transfer, subscription-wide access, Owner, User
  Access Administrator, and the synthetic identity-detection group.

## Role compatibility correction

The original design proposed Log Analytics Contributor. Microsoft now includes
a Log Analytics export `DataActions` permission in that built-in role, while
Azure Lighthouse rejects roles containing any `DataActions`. The deployment
therefore must not use Log Analytics Contributor even if it was previously
supported.

Monitoring Contributor is the least-broad current built-in role identified for
this lab that can edit monitoring settings without a `DataActions` entry. It
was separately approved before deployment.

The template accepts the managing tenant, operator-group, and role-definition
identifiers as runtime parameters. Do not save those values in this repository,
shell history, screenshots, or evidence exports.

## Safety gate

Do not run a deployment until the operator gives **fresh explicit approval**
for this exact resource group, principal, and role. Before approval, only a
read-only what-if is allowed.

From an authenticated Azure CLI session in the subscription-owning tenant:

```bash
az deployment sub what-if \
  --location eastus \
  --template-file infrastructure/lighthouse/main.bicep \
  --parameters managingTenantId='<PRIVATE_VALUE>' \
               operatorPrincipalId='<PRIVATE_VALUE>' \
               roleDefinitionId='<PRIVATE_VALUE>'
```

After reviewing what-if and receiving approval, the same command changes from
`what-if` to `create`. Do not paste real identifiers into a committed parameter
file.

## Verification

After deployment, verify all of the following before configuring telemetry:

1. The delegation appears only on `rg-cross-siem-lab`.
2. The P2 operator group can view the Log Analytics workspace.
3. The synthetic identity group has no Azure role assignment.
4. No subscription-wide delegation or role assignment exists.
5. The registration definition and assignment names are recorded privately for
   teardown.

The 2026-08-08 verification passed: the P2 operator could access the delegated
workspace resource group, its resource-group inventory contained exactly one
row, and subscription billing data returned unauthorized. Public evidence is
stored in `evidence/EVD-20260808-LIGHTHOUSE-001.json`.

## Rollback

Rollback removes the resource-group registration assignment and then the
subscription-level registration definition. Resolve their exact names with
read-only Azure queries before deletion; never use a broad or guessed target.
Confirm that the P2 tenant loses access afterward and record only sanitized
verification in public evidence.

Official references:

- [Onboard a customer to Azure Lighthouse](https://learn.microsoft.com/en-us/azure/lighthouse/how-to/onboard-customer)
- [Azure Lighthouse security practices](https://learn.microsoft.com/en-us/azure/lighthouse/concepts/recommended-security-practices)
- [Manage Microsoft Sentinel workspaces with Azure Lighthouse](https://learn.microsoft.com/en-us/azure/lighthouse/how-to/manage-sentinel-workspaces)
