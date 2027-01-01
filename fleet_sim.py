#!/usr/bin/env python3
"""Exercise swarm lock, spend-breaker, and latency behavior over HTTP."""

import argparse
import concurrent.futures
import json
import math
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, urlopen


LOCK_PATH = "src/auth/session.py"
LOCK_ENDPOINT = "v1/locks/claim"
SPEND_ENDPOINT = "v1/spend/step"
HEALTH_ENDPOINT = "health"
STEP_COSTS = (0.85, 1.40, 2.10, 2.80, 3.50)
REQUEST_TIMEOUT_SECONDS = 10
LATENCY_PROBES = 20


class MockState:
    """State shared by the local deterministic HTTP mock."""

    def __init__(self):
        self.lock = threading.Lock()
        self.lease_owner = None
        self.spent_usd = 0.0


def _json_response(handler, status, payload):
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _read_json(handler):
    try:
        length = int(handler.headers.get("Content-Length", "0"))
        return json.loads(handler.rfile.read(length).decode("utf-8"))
    except (ValueError, UnicodeError, json.JSONDecodeError):
        return None


def make_mock_handler(state):
    class MockHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/health":
                _json_response(self, 404, {"error": "not found"})
                return
            _json_response(self, 200, {"status": "ok"})

        def do_POST(self):
            payload = _read_json(self)
            if not isinstance(payload, dict):
                _json_response(self, 400, {"error": "expected JSON object"})
                return

            if self.path == "/" + LOCK_ENDPOINT:
                if payload.get("path") != LOCK_PATH or not payload.get("agent_id"):
                    _json_response(self, 400, {"error": "invalid lock claim"})
                    return
                with state.lock:
                    if state.lease_owner is not None:
                        _json_response(
                            self,
                            409,
                            {"error": "lease already held", "owner": state.lease_owner},
                        )
                        return
                    state.lease_owner = payload["agent_id"]
                _json_response(self, 200, {"granted": True, "owner": state.lease_owner})
                return

            if self.path == "/" + SPEND_ENDPOINT:
                try:
                    cost = float(payload["cost_usd"])
                    cap = float(payload["cap_usd"])
                except (KeyError, TypeError, ValueError):
                    _json_response(self, 400, {"error": "invalid spend request"})
                    return
                if not math.isfinite(cost) or not math.isfinite(cap) or cost < 0 or cap < 0:
                    _json_response(self, 400, {"error": "invalid spend amount"})
                    return
                with state.lock:
                    if state.spent_usd + cost > cap:
                        _json_response(
                            self,
                            402,
                            {
                                "error": "spend cap reached",
                                "spent_usd": round(state.spent_usd, 2),
                                "cap_usd": cap,
                            },
                        )
                        return
                    state.spent_usd += cost
                    spent = state.spent_usd
                _json_response(self, 200, {"accepted": True, "spent_usd": round(spent, 2)})
                return

            _json_response(self, 404, {"error": "not found"})

        def log_message(self, _format, *_args):
            return

    return MockHandler


@contextmanager
def local_mock_server():
    state = MockState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_mock_handler(state))
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, name="fleet-sim-http", daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=REQUEST_TIMEOUT_SECONDS)


def endpoint_url(base_url, endpoint):
    return urljoin(base_url.rstrip("/") + "/", endpoint)


def request(base_url, endpoint, method="GET", payload=None):
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request_object = Request(
        endpoint_url(base_url, endpoint),
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urlopen(request_object, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            return response.status, response.read()
    except HTTPError as error:
        return error.code, error.read()
    except (URLError, TimeoutError, OSError) as error:
        raise RuntimeError(f"{method} {endpoint} failed: {error}") from error


def run_lock_contention(base_url, workers):
    start_barrier = threading.Barrier(workers)

    def claim(worker_number):
        start_barrier.wait(timeout=REQUEST_TIMEOUT_SECONDS)
        return request(
            base_url,
            LOCK_ENDPOINT,
            method="POST",
            payload={"path": LOCK_PATH, "agent_id": f"worker-{worker_number}"},
        )[0]

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        statuses = list(executor.map(claim, range(workers)))

    grants = statuses.count(200)
    conflicts = statuses.count(409)
    if grants != 1 or conflicts != workers - 1:
        raise RuntimeError(
            f"expected 1 lease grant and {workers - 1} conflicts; "
            f"received {grants} grants and {conflicts} conflicts (HTTP {statuses})"
        )
    return f"{grants} grant, {conflicts} conflicts; no double-grants"


def run_spend_breaker(base_url, cap_usd):
    accepted_spend = 0.0
    rejected_status = None
    rejected_cost = None
    for step_number, cost in enumerate(STEP_COSTS, start=1):
        status, _body = request(
            base_url,
            SPEND_ENDPOINT,
            method="POST",
            payload={
                "run_id": "fleet-sim-runaway-loop",
                "step": step_number,
                "cost_usd": cost,
                "cap_usd": cap_usd,
            },
        )
        if status in (200, 201):
            accepted_spend += cost
            if accepted_spend > cap_usd:
                raise RuntimeError(
                    f"accepted spend ${accepted_spend:.2f} exceeded cap ${cap_usd:.2f}"
                )
            continue
        if status not in (402, 429):
            raise RuntimeError(f"unexpected spend response: HTTP {status}")
        rejected_status = status
        rejected_cost = cost
        break

    if rejected_status is None:
        raise RuntimeError(f"circuit breaker did not stop spend at ${cap_usd:.2f}")
    if accepted_spend + rejected_cost <= cap_usd:
        raise RuntimeError(
            f"breaker rejected ${rejected_cost:.2f} before the ${cap_usd:.2f} cap was reached"
        )
    return (
        f"halted at HTTP {rejected_status}; ${accepted_spend:.2f} accepted "
        f"of ${cap_usd:.2f} cap"
    )


def percentile(values, percent):
    ordered = sorted(values)
    index = max(0, math.ceil(percent / 100 * len(ordered)) - 1)
    return ordered[index]


def run_latency_probes(base_url, probes):
    samples_ms = []
    for _ in range(probes):
        started = time.perf_counter_ns()
        status, _body = request(base_url, HEALTH_ENDPOINT)
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
        if not 200 <= status < 300:
            raise RuntimeError(f"health probe returned HTTP {status}")
        samples_ms.append(elapsed_ms)
    return {
        "p50": percentile(samples_ms, 50),
        "p95": percentile(samples_ms, 95),
        "p99": percentile(samples_ms, 99),
    }


def validate_proxy_url(value):
    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise argparse.ArgumentTypeError("proxy URL must be an absolute http:// or https:// URL")
    if parsed.query or parsed.fragment:
        raise argparse.ArgumentTypeError("proxy URL must not include a query or fragment")
    return value.rstrip("/")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="use the deterministic local HTTP mock (default)",
    )
    mode.add_argument(
        "--proxy-url",
        type=validate_proxy_url,
        help="send requests to a compatible HTTP engine instead of the local mock",
    )
    parser.add_argument("--workers", type=int, default=8, help="concurrent lock claimants (default: 8)")
    parser.add_argument("--cap-usd", type=float, default=5.00, help="spend cap (default: 5.00)")
    args = parser.parse_args()
    if args.workers < 2:
        parser.error("--workers must be at least 2")
    if not math.isfinite(args.cap_usd) or args.cap_usd <= 0:
        parser.error("--cap-usd must be a finite positive amount")

    checks = []

    def record_check(name, check):
        try:
            checks.append((name, check(), "PASS"))
        except (RuntimeError, ValueError, OSError, concurrent.futures.BrokenExecutor) as error:
            checks.append((name, str(error), "FAIL"))

    def run_checks(base_url):
        record_check("Swarm lock contention", lambda: run_lock_contention(base_url, args.workers))
        record_check("Spend circuit breaker", lambda: run_spend_breaker(base_url, args.cap_usd))

        latency = None
        try:
            latency = run_latency_probes(base_url, LATENCY_PROBES)
            detail = (
                f"{LATENCY_PROBES} probes; p50 {latency['p50']:.2f} ms, "
                f"p95 {latency['p95']:.2f} ms, p99 {latency['p99']:.2f} ms"
            )
            checks.append(("Tail latency benchmark", detail, "PASS"))
        except (RuntimeError, ValueError, OSError) as error:
            checks.append(("Tail latency benchmark", str(error), "FAIL"))
        return latency

    if args.proxy_url:
        latency = run_checks(args.proxy_url)
    else:
        with local_mock_server() as base_url:
            latency = run_checks(base_url)

    print("Fleet simulation scorecard")
    print("+--------------------------+--------+------------------------------------------------------+")
    print("| Check                    | Result | Detail                                               |")
    print("+--------------------------+--------+------------------------------------------------------+")
    for name, detail, result in checks:
        print(f"| {name:<24} | {result:<6} | {detail[:52]:<52} |")
    print("+--------------------------+--------+------------------------------------------------------+")
    if latency is not None:
        print(
            "Latency percentiles (nearest-rank): "
            f"p50={latency['p50']:.2f} ms, "
            f"p95={latency['p95']:.2f} ms, "
            f"p99={latency['p99']:.2f} ms"
        )
    failures = [name for name, _detail, result in checks if result != "PASS"]
    for name, detail, result in checks:
        if result != "PASS":
            print(f"[FAIL] {name}: {detail}")
    if failures:
        return 1
    print("[PASS] All 3 fleet simulation checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
