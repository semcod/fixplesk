# `SEMCOD-FP-003`: Optional Runtime Backend or UriBus Capability Missing

## Cause
`CapabilityError` was raised because an optional companion package (`pentests`, `fixop`, `pyqual`, or `uribus`/`uritime-urtlog`) is not installed or available in the active Python environment.

## Fix
Install the required optional extra (`pip install 'fixplesk[websecurity]'`, `fixplesk[uribus]`, or `fixplesk[security]`), install `uribus` directly from PyPI (`pip install 'uribus>=0.1.0'`), or run offline commands that do not require the missing companion package.
