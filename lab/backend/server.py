"""Fixture backend for the cveradar detection lab.

This process exists so that a normalisation difference is observable, not so
that anything can be reached through it.

* ``/public`` answers 200 ``public ok``. It is the control.
* ``/admin`` answers 403 ``admin only``, always, for everyone. It is the
  protected segment, and it never serves content.

The interesting part is :func:`normalise`, which does what a typical
application front controller does before routing: drop ``;``-style path
parameters, then resolve dot segments. That is the backend half of the
normalisation disagreement the advisory describes. If this fixture resolved
paths the way the proxy does, there would be nothing to observe.

Keep it boring. No authentication, no state, no file serving, no payload.
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PUBLIC_BODY = b"public ok\n"
ADMIN_BODY = b"admin only\n"
NOT_FOUND_BODY = b"not found\n"


def normalise(raw_path: str) -> str:
    """Reduce a request path the way a front controller would.

    Path parameters are dropped and dot segments are resolved, in that order.
    ``/public/..;x/admin`` therefore becomes ``/admin`` — which is the whole
    point of the fixture, and the reason the proxy's router choice and the
    backend's route choice can disagree.

    A leading slash is always present in the result and there is no trailing
    slash, so callers can compare against literal paths.
    """
    path = raw_path.split("?", 1)[0]
    segments: list[str] = []
    for segment in path.split("/"):
        segment = segment.split(";", 1)[0]
        if segment in ("", "."):
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    return "/" + "/".join(segments)


class Handler(BaseHTTPRequestHandler):
    """Two GET routes and a 404. Nothing else is implemented, on purpose."""

    server_version = "cveradar-lab"
    sys_version = ""

    def do_GET(self) -> None:
        path = normalise(self.path)
        if path == "/public":
            self._respond(200, PUBLIC_BODY)
        elif path == "/admin":
            self._respond(403, ADMIN_BODY)
        else:
            self._respond(404, NOT_FOUND_BODY)

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Lab-Fixture", "cveradar")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        # One line per request, unbuffered, so `docker compose logs -f backend`
        # shows exactly which path the proxy forwarded.
        print(f"[backend] {self.address_string()} {format % args}", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="cveradar lab fixture backend")
    parser.add_argument("--host", default="0.0.0.0", help="bind address (0.0.0.0 inside the container)")
    parser.add_argument("--port", type=int, default=9000, help="bind port")
    args = parser.parse_args(argv)

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"[backend] listening on http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
