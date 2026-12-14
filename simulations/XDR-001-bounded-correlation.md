# XDR-001 bounded identity-endpoint correlation

This procedure is license-gated and runs only after `IDN-001` and `EDR-001`
pass independently.

## Positive test

Use the same dedicated lab account for the labeled identity and endpoint
signals inside a 30-minute window. Preserve source timestamps and verify one
correlated result with both account and device entities.

## Benign control

Repeat with a different test identity or place the endpoint activity outside
the correlation window. The combined detection must return zero results while
the independent source events remain queryable.

## Cleanup

Complete both source-procedure cleanup checklists and verify no incident remains
assigned to an automatic containment action.

