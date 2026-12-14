# Cost, data, and cleanup controls

## Cost ceiling

- Use the existing cost-capped Log Analytics workspace where practical.
- Use a Consumption Logic App, not a fixed-price Standard plan, for the small
  number of lab executions.
- Do not create a paid Defender subscription as a substitute for an eligible
  trial without a separate explicit approval.
- Record every billable resource, creation time, deletion time, quantity, and
  conservative cost estimate.

The earlier US$5/four-hour authorization applied to a temporary Azure
validation VM and does not automatically authorize new recurring resources.

## Data minimization

- Collect only Entra audit/sign-in categories and endpoint tables required by
  the four detections.
- Use synthetic identities and unique run markers.
- Replace UPNs, device names, IP addresses, tenant IDs, and subscription IDs in
  public evidence.
- Store raw evidence only in a gitignored `private/` directory.

## Cleanup checklist

- Remove temporary directory-role assignment.
- Re-enable the test user and verify sign-in only if the test disabled it.
- Release an isolated endpoint and verify health.
- Delete temporary VM, NIC, disk, IP, and test-only connectors.
- Disable automation rules after validation unless ongoing execution is wanted.
- Confirm no saved payment/renewal state remains for an expiring trial.

