# `SEMCOD-FP-003`: Optional Runtime Backend or UriBus Capability Missing

## Cause
`CapabilityError` was raised because an optional companion package (`pentests`, `fixop`, `pyqual`, or `uritime-uribus`/`urtlog`) is not installed or available in the active Python environment.

## Fix
Install the required optional extra (`pip install 'fixplesk[websecurity]'`, `fixplesk[uribus]`, or `fixplesk[security]`), or run offline commands that do not require the missing extra.
