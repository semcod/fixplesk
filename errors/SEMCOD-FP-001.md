# `SEMCOD-FP-001`: Configuration or Network Opt-In Gate Refusal

## Cause
`fixplesk` rejected an operation because required explicit configuration or opt-in was absent (`ConfigurationError`), such as `--allow-network` for live probes, missing domain registry/evidence paths, `out_dir == state_dir` collision in `UriBus`, or disallowed `apply=True` without `allow_apply=True`.

## Fix
Pass the required explicit flags/paths (`--allow-network`, offline `--report`/`--evidence`, distinct `--out-dir` and `--state-dir`) or inspect configuration with `fixplesk doctor` / `fixplesk security-uribus status`.
