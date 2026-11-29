# Ethics and authorised use

## Authorised use

cveradar is built to be run by the people responsible for the systems it
examines, or by people those responsible parties have authorised in writing.

That is not a formality. Scanning a host you do not control can violate computer
misuse law in most jurisdictions, breach a hosting provider's terms, and trigger
an incident response at an organisation that has never heard of you. The
Apache-2.0 licence grants you rights over the software. It grants you nothing
with respect to anyone else's network.

Before a scan, be able to answer three questions:

1. **Who owns the target?** A hostname, an IP and a certificate are not
   ownership. If the answer is "a customer's CDN" or "a subsidiary", find out who
   can actually authorise testing.
2. **What have they authorised?** Passive version checks only, or behavioural
   probes as well? One host or a range? During business hours or a maintenance
   window? Get it in writing, with dates.
3. **Who do you call if it breaks?** A probe should not break anything. If it
   does, you need a name and a number before you start, not after.

If any answer is missing, the correct command is the one that does not run.

## The line between detection and exploitation

The project uses a test that is easy to apply and hard to argue around:

> **Detection asks the target to describe itself. Exploitation asks the target to
> do something it should not.**

A version endpoint describing its build is self-description. A differential
status code that reveals which layer denied a request is self-description about
the request pipeline. A request that causes a privileged action to occur is
exploitation, even if the action is harmless, even if the response is empty, and
even if you meant well.

Applied to a concrete case — CVE-2026-137481:

| Action | Classification | In this repo |
|---|---|---|
| Read the version the proxy reports | detection | yes, default |
| Send a path-normalisation probe on a segment the operator named, and compare denial layers | detection, opt-in | yes, `--active` |
| Read the body of a resource that the probe reached | collection | no, and the detector does not retain bodies |
| Try a second encoding because the first did not work | exploit development | no |
| Walk the protected area once access appears to work | exploitation | no |
| Extract data to prove impact | exploitation | no |

The fourth row is where most tooling crosses the line by accident. A scanner that
retries with variations until something interesting happens is no longer
measuring; it is searching. cveradar enforces a request budget for exactly this
reason: it makes the search impossible to express.

## Why this project refuses to ship payloads

Three reasons, in ascending order of importance.

**Payloads rot.** A request that works against one build, one framework and one
backend configuration is wrong against the next. Shipping one means shipping
something that is usually broken and occasionally very effective.

**Payloads change what the project is.** A repository that contains a working
bypass is a repository that will be used as one, regardless of the README. The
licence permits that use, so the only control is not shipping the capability. It
is a weak control, and it is the one available.

**The operator's question is not "can I get in?"** It is "am I exposed, and in
what order do I fix it?". A version range and a behavioural differential answer
that. Access does not: knowing that a host is exploitable does not tell you which
of four hundred hosts to patch first, and it does not survive an audit trail.

There is also a practical argument. Detection evidence is defensible. A finding
that says "build 3.7.17, in the published range, probe observed the denial coming
from the application" can be reviewed by someone else. "I got in" cannot, and
should not be reproduced on a production system to prove it.

## How to request a detector

Open a detector request issue using the template in
`.github/ISSUE_TEMPLATE/detector_request.md`. A request is actionable when it
contains:

- the CVE identifier and a link to the vendor advisory;
- the affected and fixed version ranges, **as published**, with the source;
- what the flaw class is, in the advisory's language;
- whether it is in CISA KEV, and the current EPSS score;
- which evidence a detector could collect without exploiting anything — a
  version endpoint, a published document, a configuration file the operator
  supplies, or a behavioural differential that does not require access;
- what a local lab fixture would look like: a pinned vulnerable build and a
  pinned fixed build.

Requests that contain a working exploit, a payload, or a request that would need
to be sent to a live third-party system to be validated are closed. Requests for
products nobody can pin to a version are closed with an explanation.

Not every CVE gets a detector. Some flaws cannot be established without
attempting the exploit — see the Drupal discussion in
[detection-method.md](detection-method.md#why-some-cves-get-no-active-probe). The
answer in that case is a version-range check and an honest `unknown`, not a
clever probe.

## Responsible disclosure timelines

The project's own policy is in [SECURITY.md](../SECURITY.md): 90 days from
triage, shorter if the issue is already being exploited or already public.

For vulnerabilities in *other people's* products, the same shape applies, with
the vendor in the reporter's seat:

- **Day 0.** Report privately to the vendor. If there is a security contact,
  use it; if there is a bug bounty, use it; if there is neither, use CERT/CC's
  coordination service rather than a public issue tracker.
- **Day 0–90.** Work with the vendor. Do not publish details, do not post
  screenshots of a working attack, do not test against other people's
  deployments to "confirm scope".
- **Day 90.** Publish, or explain why not. An unpublished report that the vendor
  has ignored protects nobody.
- **Earlier** if the flaw is being exploited in the wild. At that point the
  defenders' need to know outweighs the vendor's embarrassment.
- **Later** only by agreement, and only when a fix is genuinely close.

If you report a cveradar bug and a third-party product is also affected, say so
in the report. The two disclosures go to different people and should not be
bundled.

## If you find something while scanning

Scanning occasionally turns up a real problem: an exposed dashboard, a default
credential page, a debug endpoint. The correct sequence is:

1. **Stop.** Do not open the dashboard, do not log in, do not enumerate.
2. **Preserve what you already have.** The status code, the URL, the timestamp.
   That is enough for the owner to act on.
3. **Tell the owner**, through the channel named in the authorisation. If the
   authorisation did not name a channel, that is a gap to fix before the next
   engagement.
4. **Do not tell anyone else** — not a mailing list, not social media, not a
   conference talk — until the owner has had a reasonable chance to fix it.

The distinction between "I noticed this" and "I investigated this" is legally
significant and easy to cross by accident. Staying on the right side of it is
mostly a matter of not clicking.

## Scope of the licence

Apache-2.0 grants copyright and patent rights to the software. It contains no
authorisation to access any system, no warranty that a scan is safe for a
particular target, and no indemnity if it is not. The licence's disclaimer of
warranty is not boilerplate here: the tool reports what it observed, and what it
observed may be wrong.

You are responsible for the targets you point it at. That includes the ones you
own, because a probe against your own production host at the wrong moment is
still an outage you caused.
