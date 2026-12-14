# IDN-001 controlled sign-in failures

## Preconditions

- Dedicated non-admin lab user.
- MFA/security-default state recorded.
- Sentinel ingestion health query returns recent `SigninLogs` data.
- Exact UTC test window and unique run ID prepared.

## Positive test

Attempt authentication to a Microsoft first-party sign-in page three times with
an intentionally incorrect password for the lab user. Stop after three attempts
or sooner if lockout, CAPTCHA, or unexpected behavior occurs. Never automate or
repeat this against any other identity.

## Benign control

After the environment is stable, create one isolated incorrect-password event
for the same test identity outside the positive test window. The scheduled
detection should not alert on this single event.

## Cleanup

Verify the user is not locked, complete a successful MFA-protected sign-in, and
record the result privately. Export only sanitized counts, result-code labels,
and timestamps.

