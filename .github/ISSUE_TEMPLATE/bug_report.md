---
name: Bug report
about: A crash, a wrong verdict, a broken reporter, or a documentation error
title: "[bug] "
labels: ["bug"]
---

## What happened

A clear description of the actual behaviour, including the exact output where it
matters.

## What you expected

And why — a link to the vendor advisory, the detector contract in
`docs/architecture.md`, or the specification in the docs is enough.

## Reproduction

```bash
cveradar <command> <flags>
```

Steps, if the command alone is not enough:

1.
2.

If the bug involves a target, **do not paste scan output from a system you do not
own**. Describe the response shape instead, or reproduce it against the lab in
`lab/`.

## Environment

- `cveradar version`:
- Python version:
- Operating system:
- Installed with: pip / uv / from source
- `cveradar detectors` output, if the bug involves a specific detector:

```
<paste>
```

## If the bug is a wrong verdict

- CVE:
- Reported status and confidence:
- Expected status and confidence:
- Evidence reported by `cveradar scan --format json`:

```json
<paste the finding object, redacted>
```

## Authorisation and data handling

- [ ] The target described here is mine, or I have written permission to test it.
- [ ] This report contains no credentials, personal data, or third-party scan
      output that I am not permitted to share.

Security issues in cveradar itself do **not** belong here — use
[GitHub Security Advisories](https://github.com/1m1ssher/cveradar/security/advisories/new)
instead. See
[SECURITY.md](https://github.com/1m1ssher/cveradar/blob/main/SECURITY.md).

## Anything else

Related issues, workarounds you tried, or a guess at the cause.
