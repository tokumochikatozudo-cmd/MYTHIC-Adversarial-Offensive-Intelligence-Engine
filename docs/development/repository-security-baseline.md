# Repository Security Baseline

This baseline records the minimum GitHub settings recommended for the dedicated MYTHIC repository. CI workflows intentionally receive read-only repository permissions; repository settings remain an owner-controlled responsibility.

## Branch protection for `main`

Create a branch ruleset targeting the default branch and enable:

1. Require a pull request before merging.
2. Require the `MYTHIC regression tests` and `Full-history secret scan` checks after their first successful run.
3. Block force pushes and branch deletion.
4. Require conversation resolution before merge.
5. Keep direct pushes limited to exceptional recovery; do not make bypassing checks the normal workflow.

For a single-maintainer repository, do not require an approval count that cannot be satisfied by the owner alone. A pull request plus green checks still provides a reviewable change record.

## Security features

- Enable private vulnerability reporting so security concerns can be sent without exposing them in public issues.
- Enable Dependabot security updates and alerts.
- Review the Gitleaks job on every push and pull request; the scheduled job scans the current reachable history weekly. The workflow downloads a fixed Gitleaks release and verifies its SHA-256 digest before execution.
- Review third-party action and dependency update PRs before merging. Action references in CI are pinned to full commit SHAs.
- Keep the default `GITHUB_TOKEN` permission read-only. Add a permission only when a reviewed workflow needs it.

## Account and credential handling

- Use two-factor authentication or a passkey for the GitHub account.
- Use Git Credential Manager or the GitHub app flow for local authentication; do not put passwords or tokens in command history, repository files or CI YAML.
- Keep ARTEX and other external-service credentials in the approved local credential store.
- Rotate any credential that has been pasted into a chat, issue, terminal transcript or source file.

## Release evidence

A release candidate is not ready until all of the following are true:

- CI passes on a clean recursive checkout.
- Gitleaks reports no unresolved findings in the working tree or reachable history.
- Submodule pins and local patches reproduce exactly.
- The first-party license decision is explicit. Do not imply a permissive license when none is present.
- Public documentation contains no personal workspace paths, live targets, credentials, private challenge artifacts or unsupported performance claims.
- The release note distinguishes regression evidence from production deployment and live target validation.
