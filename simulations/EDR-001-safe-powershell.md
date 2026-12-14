# EDR-001 safe PowerShell

This procedure is license-gated. Do not run it until a disposable Windows
endpoint is healthy in Defender for Endpoint.

## Positive test

Use harmless encoded PowerShell to write a unique run marker to a temporary
file. Do not download or execute payloads. Record the source time, process ID,
device, account, and report ID privately.

## Benign control

Run a normal PowerShell command that writes a different marker without encoded
or obfuscated flags. It must reach `DeviceProcessEvents` but must not match
`EDR-001`.

## Cleanup

Delete both temporary marker files, remove any temporary alert indicator, and
verify endpoint sensor health.

