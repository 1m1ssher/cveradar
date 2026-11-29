# Detection lab

> **This stack is deliberately broken, binds to `127.0.0.1` only, and must never
> be exposed to a network.** It runs a known-vulnerable proxy on purpose. Do not
> put it behind a tunnel, do not change the bind addresses, do not "just quickly"
> test it from another machine, and do not leave it running after you are done.

## What this is for

The lab exists to prove that the detectors are correct, against a build that is
known to be vulnerable and a build that is known to be fixed. It is a
measurement fixture, not an attack range.

Three containers:

| Service | Image | Host address | Role |
|---|---|---|---|
| `backend` | built from `./backend` | `http://127.0.0.1:19000` | fixture: `200` on `/public`, `403` on `/admin`, always |
| `traefik-vuln` | `traefik:v3.7.17` | `http://127.0.0.1:18081` | last vulnerable build of the 3.7 line |
| `traefik-fixed` | `traefik:v3.7.18` | `http://127.0.0.1:18082` | first fixed build of the 3.7 line |

The two Traefik services mount **byte-identical configuration** apart from
comments (`traefik-vuln.yml`, `traefik-fixed.yml`). The only variable is the
binary. If the configurations differed, a difference in behaviour could not be
attributed to the fix, and the lab would prove nothing.

The Traefik API is exposed on both instances (`--api.insecure=true`) so that a
version fingerprint has an authoritative in-product source. It is reachable on
the dedicated API ports (`18089` for the vulnerable instance, `18090` for the
fixed one) and, for convenience, under `/api` on the web ports.

## Requirements

- Docker Engine with the Compose v2 plugin (`docker compose version`).
- About 500 MB of images, pulled from Docker Hub on first start.
- No outbound network access is needed after the pull. Nothing in the stack
  reaches the internet.

## Start

```bash
cd lab
docker compose up -d --build
docker compose ps
```

Wait until `backend` reports `healthy`. The two proxies start immediately, but
their routers appear only once the backend is up and the Docker provider has
picked up the labels.

```bash
docker compose logs --tail=20 backend
```

## Expected detector verdicts

```bash
# vulnerable build
cveradar scan --url http://127.0.0.1:18081 --cve CVE-2026-137481 --fail-on any
# -> status: VULNERABLE, version 3.7.17, inside the affected range; exit code 1

# fixed build
cveradar scan --url http://127.0.0.1:18082 --cve CVE-2026-137481 --fail-on any
# -> status: NOT_VULNERABLE, version 3.7.18; exit code 0
```

`--fail-on` defaults to `none`, so drop the flag if you only want to read the
verdict and not have the command fail a shell pipeline.

| Target | Expected status | Expected version evidence |
|---|---|---|
| `http://127.0.0.1:18081` | `VULNERABLE` | `3.7.17` |
| `http://127.0.0.1:18082` | `NOT_VULNERABLE` | `3.7.18` |

### What `--active` adds here

The probe sends three requests on a random token path — `/<token>`,
`/<token>/../`, `/<token>/..;/` — and reports an anomaly only if the plain form
is rejected while the parameter-carrying form is not.

On this stack, expect **no anomaly on either instance**. The fixture defines
routes for `/public` and `/admin` only, so a random token path matches no router
and all three requests answer `404`. That is the honest result, and it is not a
detector failure: it is the price of the probe's rule that it never names a
privileged path.

```bash
cveradar scan --url http://127.0.0.1:18081 --cve CVE-2026-137481 --active
cveradar scan --url http://127.0.0.1:18082 --cve CVE-2026-137481 --active
```

Both runs should still report the verdict from the version fingerprint:
`VULNERABLE` on 18081, `NOT_VULNERABLE` on 18082. The active run must not turn the
fixed instance into a `VULNERABLE` — if it does, the probe is producing a false
positive, and that is a detector bug.

The stronger differential — *which layer* denied the request — is demonstrated by
hand below. It needs a protected segment that the operator knows about, which is
exactly what the scanner refuses to invent.

## What this lab proves, and what it deliberately does not

The lab exists to validate the detector. The detector answers one question: *is
this build inside the affected range?* This stack makes that answer meaningful
rather than a unit test against a mock, because the only variable between the two
instances is the binary — same static config, same backend, same labels.

It stops there on purpose.

The flaw is an ordering problem: a path carrying a matrix parameter can survive
normalisation long enough to select a router whose authentication middleware then
never runs. Building a request that exploits that ordering is a different
artefact from a detector, and this repository does not ship one. The vendor
advisory describes the condition; confirming impact against your own deployment
belongs in a change window, with vendor guidance, not in a README.

What you can verify here instead is that the gate is actually present, so a
`VULNERABLE` verdict has context:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18081/public   # 200
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18081/admin    # 401
```

`401` with a `WWW-Authenticate` header means the authentication middleware ran
and denied the request before the backend saw it. The backend's own answer for
the same path, reached directly, is `403`:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:19000/admin    # 403
```

A `401` from the proxy and a `403` from the application are different layers
saying no. Which layer answers is the observable that matters operationally, and
it needs no crafted request to read.

## If your results differ

| Symptom | Likely cause | What to do |
|---|---|---|
| `404` on `/api/version` for both instances | The API router label was rejected, or the API is only on the dedicated port | Try `--url http://127.0.0.1:18089` (vulnerable) and `http://127.0.0.1:18090` (fixed) |
| Both instances report `NOT_VULNERABLE` | The version document was not read at all, and the detector fell back to "no evidence" | Check `/api/version` returns JSON with a `Version` field; then check the detector, not the lab |
| Both instances show the differential | The probe is not actually being compared against the fixed build, or the fixed image is not the one you think | `docker compose images`, then `docker inspect` the running container's image digest |
| Traefik exits at startup | A configuration key is not valid for the pinned version | `docker compose logs traefik-vuln` and check the key names against the docs for that version |
| `port is already allocated` | Something else is on 18081/18082/18089/18090/19000 | `ss -ltnp \| grep -E '808[12]\|18090\|19000'` and stop the other process |
| Backend never becomes healthy | Image build failed, or the fixture crashed on start | `docker compose logs backend` |

The integrity rule for this lab: **if reality disagrees with the expectation
above, record reality.** Do not adjust the fixture until the detector passes.
A lab that is tuned to agree with the code proves nothing at all.

## Teardown

```bash
cd lab
docker compose down --remove-orphans
```

That stops and removes the containers and the network. The images stay; remove
them if you want the disk space back:

```bash
docker image rm cveradar-lab/backend:0.1.0 traefik:v3.7.17 traefik:v3.7.18
```

Confirm nothing is still listening:

```bash
ss -ltnp | grep -E '18081|18082|18089|18090|19000'
```

## Limitations

- **The lab proves the detector, not the CVE.** A passing run says the detector
  distinguishes 3.7.17 from 3.7.18 under this configuration. It says nothing
  about other deployments, other configurations, or the flaw's exploitability.
- **Tags, not digests.** `traefik:v3.7.17` is a mutable tag. For a reproducible
  CI run, pin the image digests. If a tag is ever re-pushed, the lab's premise
  changes silently.
- **One configuration.** `sanitizePath` is enabled on both instances because
  that is the deployment shape the advisory describes. A deployment with the
  option disabled is a different experiment that this lab does not run.
- **The backend is a fixture.** It strips path parameters and resolves dot
  segments because that is what makes the difference observable. A real backend
  may behave differently, and the advisory's conditions include that behaviour
  for a reason.
- **Not for CI by default.** Lab tests are marked `@pytest.mark.lab` and
  deselected unless you ask for them. A test suite that needs Docker is a test
  suite that fails on someone else's laptop for the wrong reason.

## Safety

- All ports bind to `127.0.0.1`. Do not change that.
- The Docker socket is mounted read-only into both proxies because the Docker
  provider needs it to discover the backend. That is a real privilege; it is
  acceptable only because the stack is local and disposable.
- The API is unauthenticated (`--api.insecure=true`) by design. It exposes
  version and routing metadata, nothing else — and only to localhost.
- `/admin` never serves content, whatever the proxy decides. That is not an
  oversight; it is the property that makes the differential safe to observe.
