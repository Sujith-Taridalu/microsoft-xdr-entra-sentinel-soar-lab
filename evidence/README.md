# Evidence standard

Raw portal exports and screenshots belong in the gitignored `private/`
directory. Public evidence must replace tenant, subscription, object, user,
device, IP, and incident identifiers; omit raw command lines when a labeled
indicator is sufficient; and include a SHA-256 value in `index.csv`.

A detection or automation cannot be marked `validated` unless its evidence
record exists, the referenced file exists, cleanup is verified, and repository
tests pass.

