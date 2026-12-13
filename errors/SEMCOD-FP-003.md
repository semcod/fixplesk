# `SEMCOD-FP-003`: Optional Runtime Backend or UriBus Capability Missing

## Cause
`CapabilityError` was raised because an optional companion package (`pentests`, `fixop`, `pyqual`, or `uritime-uribus`/`urtlog`) is not installed or available in the active Python environment.

## Fix
Install the required optional extra (`pip install 'fixplesk[websecurity]'` or `fixplesk[security]`), install `uritime-uribus` directly from git (`pip install 'git+https://github.com/uritime/uribus.git@e79b75e33cfc3b686c92037cc3f03e7bdefa540a'`), or run offline commands that do not require the missing companion package.
