# Scope and rules of engagement

## Authorized assets

- The author's dedicated Microsoft Entra lab tenant and test users.
- The author's Azure subscription and named lab resource group.
- A disposable Windows endpoint owned by the author.
- The existing cost-capped Log Analytics/Sentinel workspace.

## Test constraints

- Failed-sign-in tests target only a newly created lab user.
- Stop after three failed attempts or immediately if lockout, CAPTCHA, or an
  unexpected security control appears.
- Role-change testing uses the least-privileged role that produces the required
  audit event and is removed in the same session.
- Endpoint tests use Microsoft-provided safe simulations or harmless commands.
- Identity disablement and endpoint isolation require a recorded approval.
- Every state-changing test has an owner, deadline, and cleanup verification.

## Prohibited actions

- Password spraying, brute force, phishing, or social engineering of real users.
- Credential dumping or token theft.
- Malware execution beyond a recognized benign test artifact.
- Public scanning or testing third-party services.
- Saving raw credentials, tokens, or personal sign-in records in Git.

## Stop conditions

Stop the test if cost exceeds the approved ceiling, a non-lab asset is selected,
the observed resource differs from the plan, the cleanup path is unavailable,
or any action requires broader privilege than documented.

