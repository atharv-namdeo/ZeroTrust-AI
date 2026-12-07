"""Read-only SOC dashboard server (Python stdlib only).

    python -m taintgate.dashboard.server --log audit/audit.jsonl --port 8500 [--host 127.0.0.1]

Endpoints (all GET unless noted)::

    /                      the single-page dashboard (self-contained, no CDN)
    /api/events?since=N    records whose cursor key is > N (key == ``seq`` for an intact log); also
                           ``limit``, ``agent``, ``decision``, ``classification``, ``run``
    /api/stats             running KPI counters and structural seq checks
    /api/meta              log path, size, record count, verify command
    /api/verify            last verification result;  POST (header X-Requested-With: taintgate-dashboard) runs it
    /export/ndjson         the raw log as a download (filters re-serialise the matching records)
    /export/json           all records as one JSON array
    /export/ecs            Elastic Common Schema NDJSON (via ``taintgate.audit_cli``), 501 if unavailable

The log is never written. Every field except the contract's required ones is optional; unparseable lines are
surfaced as ``{"_unparsed": ...}`` records rather than hidden.
"""

from __future__ import annotations

import argparse
import bisect
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")
DEFAULT_VERIFY_CMD = "uv run taintgate-audit verify {log}"
INDEX_HTML = Path(__file__).with_name("static") / "index.html"
CSRF_HEADER = "X-Requested-With"
CSRF_VALUE = "taintgate-dashboard"
MAX_CHUNK = 16 * 1024 * 1024
MAX_OUTPUT = 20_000


def _project_root() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "pyproject.toml").is_file():
            return parent
    return Path.cwd()


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _decision_of(rec: dict) -> str:
    d = rec.get("decision")
    d = d.strip().upper() if isinstance(d, str) else ""
    return d if d in DECISIONS else "UNKNOWN"


def _is_call(rec: dict) -> bool:
    return "event" not in rec and "_unparsed" not in rec


class LogTail:
    """Incrementally reads a growing JSONL file; thread-safe; survives rotation/truncation (new ``epoch``)."""

    def __init__(self, path: Path, max_records: int = 100_000) -> None:
        self.path = Path(path)
        self.max_records = max(100, max_records)
        self._lock = threading.RLock()
        self._ino: int | None = None
        self._reset()
        self.epoch = 0

    def _reset(self) -> None:
        self.offset = 0
        self.lineno = 0
        self.records: list[dict] = []
        self.keys: list[int] = []
        self.dropped = 0
        self._last_key = -1
        self._last_seq: int | None = None
        self.stats: dict[str, Any] = self._blank_stats()

    @staticmethod
    def _blank_stats() -> dict[str, Any]:
        return {
            "records": 0,
            "calls": 0,
            "events": 0,
            "unparsed": 0,
            "decisions": dict.fromkeys(DECISIONS, 0),
            "by_agent": {},
            "by_classification": {},
            "event_kinds": {},
            "runs": 0,
            "missing_mac": 0,
            "first_ts": None,
            "last_ts": None,
            "seq_anomalies": [],
            "seq_anomaly_count": 0,
        }

    # ---- ingest ---------------------------------------------------------------------------------------
    def refresh(self) -> None:
        with self._lock:
            try:
                st = self.path.stat()
            except OSError:
                if self.offset or self.records:
                    self._reset()
                    self.epoch += 1
                    self._ino = None
                return
            if (self._ino is not None and st.st_ino != self._ino) or st.st_size < self.offset:
                self._reset()
                self.epoch += 1
            self._ino = st.st_ino
            while self.offset < st.st_size:
                try:
                    with open(self.path, "rb") as fh:
                        fh.seek(self.offset)
                        chunk = fh.read(min(MAX_CHUNK, st.st_size - self.offset))
                except OSError:
                    return
                end = chunk.rfind(b"\n")
                if end < 0:
                    # a final line without newline: only consume it when it is clearly the whole file and parses
                    if len(chunk) >= MAX_CHUNK:
                        end = len(chunk) - 1
                    else:
                        return
                for raw in chunk[: end + 1].splitlines():
                    if raw.strip():
                        self._ingest(raw)
                self.offset += end + 1
            if len(self.records) > 2 * self.max_records:
                cut = len(self.records) - self.max_records
                self.dropped += cut
                del self.records[:cut]
                del self.keys[:cut]

    def _ingest(self, raw: bytes) -> None:
        text = raw.decode("utf-8", errors="replace")
        try:
            rec = json.loads(text)
        except ValueError:
            rec = None
        if not isinstance(rec, dict):
            rec = {"_unparsed": text[:500]}
        line = self.lineno
        self.lineno += 1
        seq = rec.get("seq")
        valid_seq = isinstance(seq, int) and not isinstance(seq, bool)
        key = seq if valid_seq and seq > self._last_key else self._last_key + 1
        self._last_key = key
        rec["_k"] = key
        rec["_line"] = line
        self.records.append(rec)
        self.keys.append(key)
        self._count(rec, line, seq if valid_seq else None)

    def _count(self, rec: dict, line: int, seq: int | None) -> None:
        s = self.stats
        s["records"] += 1
        if "_unparsed" in rec:
            s["unparsed"] += 1
        elif "event" in rec:
            s["events"] += 1
            kind = str(rec.get("event"))[:60]
            s["event_kinds"][kind] = s["event_kinds"].get(kind, 0) + 1
        else:
            s["calls"] += 1
            d = _decision_of(rec)
            if d in s["decisions"]:
                s["decisions"][d] += 1
            agent = str(rec.get("agent") or "?")[:80]
            row = s["by_agent"].setdefault(agent, {"calls": 0, **dict.fromkeys(DECISIONS, 0)})
            row["calls"] += 1
            if d in row:
                row[d] += 1
            cls = rec.get("classification")
            if isinstance(cls, str) and cls:
                s["by_classification"][cls] = s["by_classification"].get(cls, 0) + 1
        if "_unparsed" not in rec and not rec.get("mac"):
            s["missing_mac"] += 1
        ts = rec.get("ts")
        if ts is not None:
            s["first_ts"] = s["first_ts"] if s["first_ts"] is not None else ts
            s["last_ts"] = ts
        self._seq_check(line, seq)

    def _seq_check(self, line: int, seq: int | None) -> None:
        s = self.stats
        anomaly = None
        if seq is None:
            anomaly = {"line": line, "seq": None, "kind": "missing-seq"}
        elif self._last_seq is None:
            if seq != 0:
                anomaly = {"line": line, "seq": seq, "kind": "starts-at-nonzero", "expected": 0}
        elif seq == self._last_seq + 1:
            pass
        elif seq <= self._last_seq:
            anomaly = {"line": line, "seq": seq, "kind": "duplicate-or-reordered", "expected": self._last_seq + 1}
        else:
            anomaly = {"line": line, "seq": seq, "kind": "gap", "expected": self._last_seq + 1}
        if seq is not None:
            self._last_seq = seq
        if anomaly:
            s["seq_anomaly_count"] += 1
            if len(s["seq_anomalies"]) < 20:
                s["seq_anomalies"].append(anomaly)

    # ---- queries --------------------------------------------------------------------------------------
    def query(
        self, since: int = -1, limit: int = 1000, flt: dict[str, str] | None = None
    ) -> tuple[list[dict], int, bool]:
        """(records with key > since matching ``flt``, next cursor, has_more)."""
        with self._lock:
            self.refresh()
            start = bisect.bisect_right(self.keys, since)
            out: list[dict] = []
            nxt = since
            i = start
            n = len(self.records)
            while i < n:
                rec = self.records[i]
                i += 1
                nxt = rec["_k"]
                if flt and not _matches(rec, flt):
                    continue
                out.append(rec)
                if len(out) >= limit:
                    break
            return out, nxt, i < n

    def snapshot_stats(self) -> dict[str, Any]:
        with self._lock:
            self.refresh()
            s = json.loads(json.dumps(self.stats))
            calls = s["calls"]
            d = s["decisions"]
            s["block_rate"] = d["BLOCK"] / calls if calls else 0.0
            s["step_up_rate"] = d["STEP_UP"] / calls if calls else 0.0
            s["epoch"] = self.epoch
            s["retained"] = len(self.records)
            s["dropped"] = self.dropped
            return s

    def raw_size(self) -> int:
        try:
            return self.path.stat().st_size
        except OSError:
            return 0


def _matches(rec: dict, flt: dict[str, str]) -> bool:
    if "decision" in flt and _decision_of(rec) != flt["decision"].upper():
        return False
    for key, field in (("agent", "agent"), ("classification", "classification"), ("run", "run_id")):
        if key in flt and str(rec.get(field, "")) != flt[key]:
            return False
    return True


def _public(rec: dict) -> dict:
    return rec  # records are served as written (plus the internal _k/_line cursors)


# ---- verification -------------------------------------------------------------------------------------
class Verifier:
    """Runs the configured verify command (never through a shell) and remembers the last result."""

    def __init__(self, log: Path, command: str = DEFAULT_VERIFY_CMD, cwd: Path | None = None, timeout: int = 120):
        self.log = log
        self.command = command
        self.cwd = cwd or _project_root()
        self.timeout = timeout
        self.last: dict[str, Any] | None = None
        self._lock = threading.Lock()

    def argv(self) -> list[str]:
        return [part.replace("{log}", str(self.log)) for part in shlex.split(self.command)]

    def run(self) -> dict[str, Any]:
        if not self._lock.acquire(blocking=False):
            return {"status": "busy", "message": "a verification is already running", "command": self.command}
        try:
            self.last = self._run()
            return self.last
        finally:
            self._lock.release()

    def _run(self) -> dict[str, Any]:
        argv = self.argv()
        base: dict[str, Any] = {"command": " ".join(shlex.quote(a) for a in argv), "checked_at": _now_iso()}
        if not argv or shutil.which(argv[0]) is None:
            return {
                **base,
                "status": "unavailable",
                "exit_code": None,
                "message": f"verify command not found on this host: {argv[0] if argv else '(empty)'}",
                "stdout": "",
                "stderr": "",
            }
        t0 = time.monotonic()
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout, cwd=self.cwd, check=False)
        except subprocess.TimeoutExpired:
            return {**base, "status": "error", "exit_code": None, "message": f"timed out after {self.timeout}s"}
        except OSError as exc:
            return {**base, "status": "unavailable", "exit_code": None, "message": str(exc), "stdout": "", "stderr": ""}
        out, err = proc.stdout[-MAX_OUTPUT:], proc.stderr[-MAX_OUTPUT:]
        blob = (out + err).lower()
        missing = any(
            m in blob
            for m in ("no such command", "failed to spawn", "program not found", "no module named", "command not found")
        )
        if proc.returncode == 0:
            status, message = "verified", "audit log verified: the integrity chain is intact"
        elif missing and proc.returncode != 1:
            status, message = "unavailable", "the verify command is not installed yet"
        elif proc.returncode == 1:
            status, message = "tampered", "verification FAILED: the audit log does not verify"
        else:
            status, message = "error", f"verifier could not complete (exit {proc.returncode}): missing key or log?"
        return {
            **base,
            "status": status,
            "exit_code": proc.returncode,
            "message": message,
            "stdout": out,
            "stderr": err,
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }


# ---- HTTP ---------------------------------------------------------------------------------------------
class App:
    def __init__(self, log: Path, verify_cmd: str = DEFAULT_VERIFY_CMD, max_records: int = 100_000, verbose=False):
        self.log = Path(log)
        self.tail = LogTail(self.log, max_records)
        self.verifier = Verifier(self.log, verify_cmd)
        self.verbose = verbose
        self.started = _now_iso()

    def meta(self) -> dict[str, Any]:
        self.tail.refresh()
        return {
            "log": str(self.log),
            "exists": self.log.exists(),
            "size": self.tail.raw_size(),
            "records": self.tail.stats["records"],
            "epoch": self.tail.epoch,
            "verify_command": self.verifier.command,
            "server_time": _now_iso(),
            "started": self.started,
        }


def _ecs_converter():
    try:
        from taintgate.audit_cli import to_ecs
    except Exception:  # noqa: BLE001
        return None
    return to_ecs


def make_handler(app: App) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "TaintGateDashboard/1"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            if app.verbose:
                sys.stderr.write(f"{self.address_string()} - {fmt % args}\n")

        # -- helpers --
        def _send(self, status: int, body: bytes, ctype: str, extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, obj: Any, status: int = 200) -> None:
            self._send(status, json.dumps(obj, ensure_ascii=False).encode(), "application/json; charset=utf-8")

        def _err(self, status: int, msg: str) -> None:
            self._json({"error": msg}, status)

        # -- routing --
        def do_HEAD(self) -> None:
            self.do_GET()

        def do_GET(self) -> None:
            url = urlsplit(self.path)
            q = {k: v[-1] for k, v in parse_qs(url.query).items()}
            path = url.path
            try:
                if path in ("/", "/index.html"):
                    return self._index()
                if path == "/api/events":
                    return self._events(q)
                if path == "/api/stats":
                    return self._json(app.tail.snapshot_stats())
                if path == "/api/meta":
                    return self._json(app.meta())
                if path == "/api/verify":
                    return self._json({"last": app.verifier.last, "command": app.verifier.command})
                if path.startswith("/export/"):
                    return self._export(path[len("/export/") :], q)
                if path == "/healthz":
                    return self._json({"ok": True})
            except (BrokenPipeError, ConnectionResetError):
                return None
            return self._err(404, "not found")

        def do_POST(self) -> None:
            if urlsplit(self.path).path != "/api/verify":
                return self._err(404, "not found")
            if self.headers.get(CSRF_HEADER) != CSRF_VALUE:
                return self._err(403, f"missing {CSRF_HEADER} header")
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(min(length, 65536))
            return self._json(app.verifier.run())

        # -- handlers --
        def _index(self) -> None:
            try:
                html = INDEX_HTML.read_text(encoding="utf-8")
            except OSError:
                return self._err(500, "dashboard page missing from the installation")
            nonce = secrets.token_urlsafe(16)
            html = html.replace("__NONCE__", nonce)
            csp = (
                f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                "style-src-attr 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; "
                "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            )
            self._send(200, html.encode(), "text/html; charset=utf-8", {"Content-Security-Policy": csp})

        def _events(self, q: dict[str, str]) -> None:
            try:
                since = int(q.get("since", -1))
                limit = max(1, min(int(q.get("limit", 1000)), 5000))
            except ValueError:
                return self._err(400, "since and limit must be integers")
            flt = {k: q[k] for k in ("agent", "decision", "classification", "run") if q.get(k)}
            recs, nxt, more = app.tail.query(since, limit, flt)
            st = app.tail.stats
            self._json(
                {
                    "epoch": app.tail.epoch,
                    "events": [_public(r) for r in recs],
                    "next": nxt,
                    "has_more": more,
                    "total": st["records"],
                    "dropped": app.tail.dropped,
                    "exists": app.log.exists(),
                }
            )

        def _export(self, kind: str, q: dict[str, str]) -> None:
            flt = {k: q[k] for k in ("agent", "decision", "classification", "run") if q.get(k)}
            if kind == "ndjson" and not flt:
                return self._raw_export()
            recs, _, _ = app.tail.query(-1, 10**9, flt)
            clean = [{k: v for k, v in r.items() if k not in ("_k", "_line")} for r in recs]
            if kind == "ndjson":
                body = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in clean)
                return self._download(body.encode(), "application/x-ndjson", "taintgate-audit-filtered.ndjson")
            if kind == "json":
                return self._download(
                    json.dumps(clean, ensure_ascii=False, indent=1).encode(), "application/json", "taintgate-audit.json"
                )
            if kind == "ecs":
                to_ecs = _ecs_converter()
                if to_ecs is None:
                    return self._err(501, "ECS export needs taintgate.audit_cli (click); use `taintgate-audit export`")
                body = "".join(json.dumps(to_ecs(r), ensure_ascii=False) + "\n" for r in clean if "_unparsed" not in r)
                return self._download(body.encode(), "application/x-ndjson", "taintgate-audit-ecs.ndjson")
            return self._err(404, "unknown export format (ndjson, json, ecs)")

        def _raw_export(self) -> None:
            try:
                size = app.log.stat().st_size
            except OSError:
                return self._download(b"", "application/x-ndjson", "taintgate-audit.ndjson")
            with open(app.log, "rb") as fh:
                data = fh.read(size)
            cut = data.rfind(b"\n")
            self._download(data[: cut + 1], "application/x-ndjson", "taintgate-audit.ndjson")

        def _download(self, body: bytes, ctype: str, filename: str) -> None:
            self._send(200, body, ctype, {"Content-Disposition": f'attachment; filename="{filename}"'})

    return Handler


def serve(app: App, host: str, port: int) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), make_handler(app))
    httpd.daemon_threads = True
    return httpd


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="TaintGate SOC dashboard (read-only, stdlib only)")
    ap.add_argument("--log", default=os.environ.get("TAINTGATE_AUDIT_PATH", "audit/audit.jsonl"), help="audit JSONL")
    ap.add_argument("--host", default="127.0.0.1", help="bind address (default loopback; the page has no auth)")
    ap.add_argument("--port", type=int, default=8500)
    ap.add_argument("--verify-cmd", default=DEFAULT_VERIFY_CMD, help="command for the Verify button; {log} is replaced")
    ap.add_argument("--max-records", type=int, default=100_000, help="records kept in memory for the live view")
    ap.add_argument("-v", "--verbose", action="store_true", help="log HTTP requests")
    args = ap.parse_args(argv)
    app = App(Path(args.log), args.verify_cmd, args.max_records, args.verbose)
    httpd = serve(app, args.host, args.port)
    print(f"TaintGate dashboard on http://{args.host}:{args.port}/  (log: {args.log})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
