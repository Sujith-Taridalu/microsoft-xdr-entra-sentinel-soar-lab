# Sentinel watchlists

`lab-identity-scope` is the fail-closed allowlist used by `IDN-001` and
`IDN-002`. Its `SearchKey` must contain only normalized UPNs for synthetic P2
lab users.

Generate the private CSV without committing the real UPN:

```bash
python3 scripts/build_watchlist.py --upn '<synthetic-user-upn>'
```

The command writes `private/lab-identity-scope.csv`, which is gitignored. Import
that file into Microsoft Sentinel using alias `lab-identity-scope`. If the
watchlist is absent or empty, both identity detections return no results.

Never replace the inner lookup with a broad tenant-wide fallback.
