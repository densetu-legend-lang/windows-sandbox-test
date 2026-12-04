# windows-sandbox-test

Disposable Windows native diagnostics using standard GitHub-hosted runners.

## Run and inspect

- Update only `probe.py` on `main` with a reviewed, synthetic test. A push triggers the existing workflow once.
- The workflow downloads the script at the exact triggering commit, prints its SHA-256, and runs Python with a three-minute job timeout.
- Inspect the run for that commit and the job's raw logs. The current probe prints one `PROBE_RESULT` JSON record with per-check status, duration and error details, and exits nonzero if a check fails.
- Do not retry an ambiguous or terminal run automatically. Check the saved commit/run/job identifiers first. Retain earlier results through Git history and Actions logs; logs have finite retention.

## Confirmed capabilities (2026-12-05 JST)

- [Run 1](https://github.com/densetu-legend-lang/windows-sandbox-test/actions/runs/47388399247): Windows Server 2025, build 26100; Python and AppContainer/WFP API availability.
- [Run 2](https://github.com/densetu-legend-lang/windows-sandbox-test/actions/runs/47389216121): commit `fbbd4c056d9483609718f937a704ce28404ddeaf`; remote source update, automatic execution, logs, NTFS, empty JobObject create/close, scratch cleanup. UAC registry value 1; elevated token type Default (not a split token).
- [Run 3](https://github.com/densetu-legend-lang/windows-sandbox-test/actions/runs/47389569071): commit `856ea4fb89bb840ab9d015b42dd22abdefcc3486`; all four diagnostic groups PASS. Script SHA-256 `2cecf506fae1709298c7ca1516d1bc1da8b0b0b2bb3ca63856b0c99d04f1dd40`. WFP engine open/close without policy edits, AppContainer SID derivation without profile creation, scratch exclusive-create/hardlink/replace, tool inventory. Python command 3.12.10, py launcher default 3.15.2, PowerShell 7.6.10, Node 22.23.5, Git 2.56.1.windows.1, .NET 11.0.100.

## Boundaries

Public repository: only independently written synthetic examples and non-sensitive diagnostics. Never commit private project files, credentials, user data, production logs or proprietary snippets. No external service authentication, extra paid runners, scheduled jobs, broad permissions, or production deployment. No global firewall changes. The current workflow has `permissions: {}` and runs only on main-branch changes to probe.py. Runner images and tool versions may change; observe actual versions per run. Do not interpret API presence, successful WFP session, SID derivation, or scratch operation as proof of filesystem/network isolation, actual application compatibility, or formal acceptance on a different computer.

Use the existing workflow and only add focused tests where they materially reduce manual testing. Avoid general-purpose execution infrastructure and redundant runs.
