# Contributing

Two things are welcome: better detection, and better triage. Everything else is
optional.

## What gets rejected

Exploit payloads. Working authentication bypasses, RCE strings, file-read
payloads, weaponised PoCs, and "just to prove it works" request sequences are
rejected in review without discussion. This is a detection toolkit; a pull
request that turns it into something else will not be merged, however good the
code is.

Also rejected: detectors for products the contributor cannot describe from a
vendor advisory, detectors with no offline test, and changes that add a network
call to a detector that claims `requires_network = False`.

## Development setup

Python 3.10 or newer. `uv` is the supported path.

```bash
git clone https://github.com/1m1ssher/cveradar.git
cd cveradar
uv venv
uv pip install -e ".[dev]"
```

Without uv:

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

## Quality gates

All three must pass before a pull request is reviewed. They are fast; run them
locally rather than waiting for CI.

```bash
uv run ruff check src tests
uv run mypy
uv run pytest
```

- `ruff check` uses the rule set in `pyproject.toml` (`E`, `F`, `I`, `UP`, `B`,
  `SIM`, `C4`, `RUF`), line length 100.
- `mypy` runs in strict mode over `src/`. Full annotations, no untyped defs, no
  unexplained `# type: ignore`.
- `pytest` must pass with **no network access**. Tests that need the network are
  marked `@pytest.mark.network` and are deselected by default; tests that need
  the docker lab are marked `@pytest.mark.lab`. A test that quietly reaches out
  to the internet will fail in CI and will be sent back.

Run the offline suite the way CI does:

```bash
uv run pytest -m "not network and not lab"
```

## The detector contract

A detector answers one narrow question for one CVE against one target and
returns a `Finding`. The contract lives in `src/cveradar/engines/base.py`; read
it before writing one.

Required:

1. **Class attributes.** `name` (lowercase `<product>-<cve-id-lowercase>`),
   `cve_ids`, `summary` (one sentence, no marketing), `products`,
   `requires_network`, `supports_active`, `remediation`.
2. **`detect(self, target, cve=None) -> Finding`.** It must never raise. Wrap
   the body in `try/except` and return `self.error(target, exc, cve)` on
   failure. An exception escaping `detect` fails the run instead of reporting
   one finding.
3. **Evidence or silence.** Every status other than `unknown` attaches concrete
   evidence: the version string that was parsed, the config key that was read,
   the status codes that were compared. A finding with no evidence is a guess
   with a confidence label on it.
4. **Budget discipline.** Spend requests through `self._requests.spend()` so
   `max_requests` is enforced. Do not retry in a loop.
5. **Passive by default.** If the detector observes behaviour rather than
   reading a version, it must gate that on `self.options.active` and advertise
   `supports_active = True`. Without `--active` it returns what it can establish
   passively, or `unknown` with a reason.
6. **No payloads.** Probe paths are constructed from `random_token()`. A
   detector must never request a path it discovered on the target, never
   authenticate, and never claim access it did not establish. See
   [docs/ethics.md](docs/ethics.md).

## What a new detector ships with

A pull request that adds a detector is not complete until it contains all four:

1. **The detector** in `src/cveradar/detectors/`, registered with `@register`.
2. **Offline tests** in `tests/`, driven by `NullClient` or a scripted stub
   response. Cover the affected case, the fixed case, the no-version case, and
   the transport-failure case. No test may touch the network.
3. **A lab entry** in `lab/` — a pinned vulnerable build and a pinned fixed
   build, both bound to `127.0.0.1` — plus the expected verdicts in
   `lab/README.md`. If the flaw cannot be reproduced in a local fixture, say so
   in the pull request and explain how the detector was validated instead.
4. **A documentation page** in `docs/`, advisory-style: summary, affected and
   fixed versions, flaw class, how the detector establishes exposure, what
   confidence it assigns and why, remediation, references.

Add a `CHANGELOG.md` entry under `## [Unreleased]` as well.

## Style

- Match the surrounding code. Type hints everywhere, `from __future__ import
  annotations`, docstrings that explain *why* a thing exists rather than
  restating its name.
- Comments describe constraints, not history. `# budget is enforced here, not by
  convention` earns its line; `# increment counter` does not.
- No new runtime dependency without a paragraph in the pull request explaining
  what it replaces. The runtime dependency list is deliberately three packages.
- User-facing strings are plain and specific. No emoji, no exclamation marks, no
  adjectives that cannot be measured.

## Commits and pull requests

- One logical change per commit. Imperative subject line, 72 characters or
  fewer: `add drupal version-range detector`, not `added stuff`.
- In the pull request body: what the change establishes, how it was verified,
  and what it deliberately does not do.
- Reference the vendor advisory for any new detection logic. If the advisory
  does not state something (a fixed version, a CVSS vector), do not invent it —
  write "per NVD" or "confirm against the vendor advisory" and move on.

## Licence

Contributions are accepted under Apache-2.0, the licence in [LICENSE](LICENSE).
By opening a pull request you confirm you have the right to submit the code
under those terms.

## Conduct

Participation is covered by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Reports of
harassment or bad-faith behaviour go to the maintainer privately, not to a public
issue.
