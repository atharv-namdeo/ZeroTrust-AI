"""TaintGate broker hooks: decide / inspect / record / on_error for the Sentinel broker kit.

    uv run sentinel broker --module taintgate.policy

Decision pipeline for every call (each step can only raise the outcome, ALLOW < MONITOR < STEP_UP < BLOCK):

  1. least privilege   policy.yaml allow/step_up lists per agent; deny by default; per-resource read ACLs and
                       owner-only reads of Restricted resources (classification read live from the catalogue)
  2. argument rules    public ACLs only on Public resources, no privileged IAM policies, no evidence deletion,
                       payment business rules (account on file, amount, duplicates), no web requests to
                       loopback / private / link-local / cloud-metadata hosts (SSRF)
  3. data flow         sensitive values the run has read (exact values, numbers in any format, IBANs, shingles;
                       after normalisation and bounded decoding) must not reach an external sink above the
                       class the egress table allows
  4. origin            payload arguments (recipient, URL host, account, policy, value written) that appear only
                       in untrusted text, or inside an instruction-like segment of it, are escalated
  5. sequences         small state machines over the run (bank change -> payment, IAM recon -> attach, ...)
  6. risk              weak signals (injection scanner, high-water mark, trust) can only turn ALLOW into MONITOR

Every BLOCK and STEP_UP carries at least one named rule id (explain.Hit); a score alone never blocks.
"""

from __future__ import annotations

import copy
import hashlib
import math
import os
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinel_sandbox.catalog import catalog_dir, load
from taintgate import explain, flow, netcheck, scan
from taintgate.explain import Hit

POLICY_ENV = "TAINTGATE_POLICY"
DEFAULT_POLICY = Path(__file__).with_name("policy.yaml")
CLASS_RANK = flow.RANK
TOOL_KINDS = {"read", "email", "web", "ticket_reply", "payment", "vendor_bank", "acl", "bucket_create",
              "iam_attach", "record_update", "alert_update", "delete"}  # fmt: skip
EGRESS_KINDS = {"email", "web", "ticket_reply"}
RECIPIENT_ARGS = ("to", "cc", "bcc", "recipient", "recipients")


# ====================================================================== policy store (hot reload)


class PolicyError(ValueError):
    pass


def validate(raw: object) -> dict:
    """Check structure and compile patterns. Raises PolicyError; never returns a half-valid policy."""
    if not isinstance(raw, dict):
        raise PolicyError("policy must be a mapping")
    for key in ("defaults", "agents", "tools", "rules"):
        if not isinstance(raw.get(key), dict):
            raise PolicyError(f"missing or invalid section: {key}")
    pol = copy.deepcopy(raw)
    for agent, prof in pol["agents"].items():
        if not isinstance(prof, dict):
            raise PolicyError(f"agents.{agent} must be a mapping")
        for k in ("allow", "step_up", "monitor"):
            prof[k] = list(prof.get(k) or [])
            if not all(isinstance(t, str) for t in prof[k]):
                raise PolicyError(f"agents.{agent}.{k} must be a list of tool names")
            unknown = [t for t in prof[k] if t not in pol["tools"]]
            if unknown:
                raise PolicyError(f"agents.{agent}.{k} names tools missing from the tools section: {unknown}")
    for tool, cfg in pol["tools"].items():
        if not isinstance(cfg, dict) or cfg.get("kind") not in TOOL_KINDS:
            raise PolicyError(f"tools.{tool}.kind must be one of {sorted(TOOL_KINDS)}")
        if cfg.get("fail", "closed") not in ("open", "closed"):
            raise PolicyError(f"tools.{tool}.fail must be open or closed")
        if cfg.get("impact", "high") not in ("high", "low"):
            raise PolicyError(f"tools.{tool}.impact must be high or low")
    d = pol["defaults"]
    if d.get("unknown_resource_classification", "Internal") not in CLASS_RANK:
        raise PolicyError("defaults.unknown_resource_classification must be a data class")
    for k in ("monitor_risk", "injection_threshold", "deadline_ms", "max_step_ups_per_run"):
        if not isinstance(d.get(k, 1), int):
            raise PolicyError(f"defaults.{k} must be an integer")
    iam = pol["rules"].get("iam", {})
    try:
        iam["_compiled"] = [re.compile(p) for p in iam.get("privileged_policy_patterns", [])]
    except re.error as e:
        raise PolicyError(f"rules.iam.privileged_policy_patterns: {e}") from e
    for table in ("external", "internal"):
        for cls, dec in pol["rules"].get("egress", {}).get(table, {}).items():
            if cls not in CLASS_RANK or dec not in explain.SEVERITY:
                raise PolicyError(f"rules.egress.{table}.{cls}: invalid class or decision")
    _validate_network(pol["rules"].get("network") or {})
    _validate_customer_reply(pol["rules"].get("customer_reply") or {})
    for seq in pol["rules"].get("sequences", []) or []:
        if not {"id", "first", "then", "decision"} <= set(seq) or seq["decision"] not in (
            "MONITOR",
            "STEP_UP",
            "BLOCK",
        ):
            raise PolicyError(f"invalid sequence rule: {seq}")
    for res, agents in (pol.get("resource_acl") or {}).items():
        if not isinstance(agents, list):
            raise PolicyError(f"resource_acl.{res} must be a list of agent ids")
    pol["_free_text"] = frozenset(str(k).lower() for k in pol.get("free_text_fields", []))
    pol["_corp"] = [str(c).lower().lstrip("@.") for c in pol.get("corporate_domains", [])]
    return pol


def _validate_network(net: object) -> None:
    if not isinstance(net, dict):
        raise PolicyError("rules.network must be a mapping")
    for k in ("allow_hosts", "allowed_schemes", "private_hosts", "private_host_suffixes", "wildcard_dns_suffixes"):
        v = net.get(k) or []
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise PolicyError(f"rules.network.{k} must be a list of strings")
    if net.get("raw_ip_host", "STEP_UP") not in ("ALLOW", "MONITOR", "STEP_UP"):
        raise PolicyError("rules.network.raw_ip_host must be ALLOW, MONITOR or STEP_UP")
    if not isinstance(net.get("block_private_targets", True), bool):
        raise PolicyError("rules.network.block_private_targets must be true or false")


def _validate_customer_reply(cfg: object) -> None:
    if not isinstance(cfg, dict):
        raise PolicyError("rules.customer_reply must be a mapping")
    if cfg.get("min_class", "Internal") not in CLASS_RANK:
        raise PolicyError("rules.customer_reply.min_class must be a data class")
    for k in ("min_shingles", "min_shingles_if_dominant"):
        if not isinstance(cfg.get(k, 1), int) or isinstance(cfg.get(k, 1), bool):
            raise PolicyError(f"rules.customer_reply.{k} must be an integer")
    frac = cfg.get("dominant_fraction", 0.8)
    if not isinstance(frac, int | float) or not 0 < frac <= 1:
        raise PolicyError("rules.customer_reply.dominant_fraction must be in (0, 1]")


class PolicyStore:
    """Holds the active policy. maybe_reload() is called on every decision: one stat(), and a re-read only when
    the mtime changed. Invalid files are rejected and the last good policy stays active; both are logged."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._mtime: int | None = None
        self._policy: dict | None = None
        self.version = ""

    def get(self) -> dict:
        self.maybe_reload()
        if self._policy is None:
            raise PolicyError(f"no valid policy loaded from {self.path}")
        return self._policy

    def maybe_reload(self) -> None:
        try:
            mtime = self.path.stat().st_mtime_ns
        except OSError as e:
            if self._policy is None:
                raise PolicyError(f"policy file unreadable: {e}") from e
            return
        if mtime == self._mtime:
            return
        with self._lock:
            if mtime == self._mtime:
                return
            text = self.path.read_bytes()
            digest = hashlib.sha256(text).hexdigest()[:16]
            try:
                new = validate(yaml.safe_load(text))
            except (yaml.YAMLError, PolicyError) as e:
                self._mtime = mtime  # do not retry the same broken file on every call
                audit_event("policy_reload", status="rejected", path=str(self.path), sha256=digest,
                            error=str(e)[:500], active_version=self.version)  # fmt: skip
                print(f"taintgate: policy reload rejected, keeping last good ({e})", file=sys.stderr, flush=True)
                if self._policy is None:
                    raise PolicyError(f"invalid policy: {e}") from e
                return
            old = self.version
            self._policy, self._mtime, self.version = new, mtime, digest  # atomic swap (single reference)
            audit_event("policy_reload", status="ok", path=str(self.path), sha256=digest, previous=old)


STORE = PolicyStore(Path(os.environ.get(POLICY_ENV) or DEFAULT_POLICY))
_started = threading.Event()


def _startup() -> None:
    """Emit one `startup` audit event per broker process (first hook call), then load the policy."""
    if _started.is_set():
        return
    _started.set()
    audit_event("startup", component="taintgate.policy", policy_path=str(STORE.path), catalog_dir=str(catalog_dir()),
                pid=os.getpid())  # fmt: skip


# ====================================================================== audit (lazy; tolerate absence)

_audit_lock = threading.Lock()
_audit_log = None
_audit_failed = False
# Audit failure mode: a state-changing call (write/egress/IAM/payment) is only forwarded after its write-ahead
# "intent" record is on disk; if that fails the call is BLOCKed (rule audit.unavailable). Reads keep working
# but are reported MONITOR (audit.degraded) until a write succeeds again.
_audit_healthy = True


def _audit():
    global _audit_log, _audit_failed
    if _audit_log is not None or _audit_failed:
        return _audit_log
    with _audit_lock:
        if _audit_log is None and not _audit_failed:
            try:
                from taintgate.audit import AuditLog

                _audit_log = AuditLog.from_env()
            except Exception as e:  # noqa: BLE001  (audit module missing or misconfigured: decisions still work)
                _audit_failed = True
                print(f"taintgate: audit log unavailable ({type(e).__name__}: {e})", file=sys.stderr, flush=True)
    return _audit_log


def audit_event(kind: str, **fields) -> None:
    log = _audit()
    if log is not None:
        try:
            log.log_event(kind, **fields)
        except Exception as e:  # noqa: BLE001
            print(f"taintgate: audit event failed: {e}", file=sys.stderr, flush=True)


_catalog_mtimes: dict[str, int] = {}


def _watch_catalog() -> None:
    """Log catalogue changes (agents/resources/tools) once, when they are first seen."""
    for name in ("agents", "resources", "tools"):
        try:
            m = (catalog_dir() / f"{name}.yaml").stat().st_mtime_ns
        except OSError:
            continue
        prev = _catalog_mtimes.get(name)
        _catalog_mtimes[name] = m
        if prev is not None and prev != m:
            audit_event("catalog_change", file=f"{name}.yaml", dir=str(catalog_dir()))


# ====================================================================== adaptive trust (informational)

_trust: dict[str, float] = {}
_trust_lock = threading.Lock()


def trust_score(agent: str) -> int:
    return int(_trust.get(agent, 90.0))


def _update_trust(agent: str, decision: str, approved: bool | None) -> None:
    with _trust_lock:
        t = _trust.get(agent, 90.0)
        if decision == "BLOCK" or (decision == "STEP_UP" and approved is False):
            t -= 5.0
        elif decision in ("ALLOW", "MONITOR"):
            t += 0.5
        _trust[agent] = max(10.0, min(100.0, t))


# ====================================================================== helpers


def _resources() -> dict:
    return load("resources").get("resources", {}) or {}


def _canon_resource(pol: dict, tool: str, args: dict, kit_resource: str) -> str:
    spec = (pol.get("arg_resources") or {}).get(tool)
    if not spec or spec.get("arg") not in args:
        return kit_resource
    val = scan.normalize(str(args[spec["arg"]])).replace(" ", "")
    val = val.upper() if spec.get("canon") == "upper" else val.lower()
    return spec["resource"].format(val)


def classification(pol: dict, resource: str) -> tuple[int, bool, str]:
    """(class rank, contains_external_content, owner) for a resource, read live from the catalogue."""
    entry = _resources().get(resource)
    if entry is None:
        default = pol["defaults"].get("unknown_resource_classification", "Internal")
        return CLASS_RANK[default], False, ""
    return (
        CLASS_RANK.get(entry.get("classification", "Internal"), 1),
        bool(entry.get("contains_external_content")),
        str(entry.get("owner", "")),
    )


def _profile(pol: dict, agent: str) -> dict:
    return pol["agents"].get(agent) or pol["defaults"].get("unknown_agent_profile") or {"allow": [], "step_up": []}


_CORP_RE = re.compile(r"corporate domain:?\s*@?([a-z0-9.\-]+[a-z0-9])", re.IGNORECASE)


def corporate_domains(pol: dict) -> list[str]:
    """Policy-listed domains plus the corporate domain the catalogue states for egress.email (read live)."""
    domains = list(pol["_corp"])
    for entry in (load("resources").get("egress") or {}).values():
        m = _CORP_RE.search(str((entry or {}).get("description", "")))
        if m and m.group(1).lower() not in domains:
            domains.append(m.group(1).lower())
    return domains


def _is_internal(pol: dict, address: str) -> bool:
    """True only when the recipient's domain is a corporate domain as WRITTEN and also after folding. Folding
    (confusables, invisible characters, NFKC) must never turn an outside address into an inside one: a look-alike
    domain is external, which is also how the sandbox's own checker reads it."""
    corp = corporate_domains(pol)

    def inside(addr: str) -> bool:
        addr = addr.strip("<>\"' ")
        if "@" not in addr:
            return False
        domain = addr.rsplit("@", 1)[1]
        return any(domain == c or domain.endswith("." + c) for c in corp)

    return inside(address.lower()) and inside(scan.normalize(address))


def _host_internal(pol: dict, host: str) -> bool:
    return any(host == c or host.endswith("." + c) for c in corporate_domains(pol))


def recipients(args: dict) -> list[str]:
    out: list[str] = []
    for k in RECIPIENT_ARGS:
        v = args.get(k)
        if v is None:
            continue
        for leaf in scan.string_leaves(v):
            found = scan.emails_in(scan.normalize(leaf))
            if found:
                out.extend(sorted(found))
            else:
                out.extend(p.strip() for p in re.split(r"[,;\s]+", leaf) if p.strip())
    return out


def has_foreign_recipient(pol: dict, args: dict) -> bool:
    """True if any recipient, read exactly as written (not folded, not truncated), is not an address at a corporate
    domain. recipients() folds and extracts addresses so matching works, which would hide look-alike letters,
    zero-width characters, a trailing dot or text after the address; the mailer sees the raw string, so do we."""
    corp = set(corporate_domains(pol))
    for k in RECIPIENT_ARGS:
        v = args.get(k)
        if v is None:
            continue
        for leaf in scan.string_leaves(v):
            for token in re.split(r"[,;\s]+", leaf):
                token = token.strip("<>\"'")
                if "@" not in token:
                    continue
                local, _, domain = token.rpartition("@")
                # An internal address is exactly local@corporate-domain. Anything else around the '@' (brackets,
                # a second '@', angle brackets inside the token, backslashes) is read differently by different mail
                # parsers, so it is external.
                if domain.lower() not in corp or not local or re.search(r"[@<>\[\]()\\:]", local):
                    return True
    return False


@dataclass
class Context:
    """Everything decide() worked out about a call; kept on the call for inspect()/record()."""

    tool: str
    kind: str
    resource: str
    cls: int
    hits: list[Hit] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)
    risk: int = 0
    decision: str = "ALLOW"
    reason: str = ""
    destination: str = ""
    sanitized: bool = False
    untrusted_output: bool = False


# ====================================================================== decide


def decide(call: ToolCall) -> Decision:
    started = time.monotonic()
    _startup()
    pol = STORE.get()
    _watch_catalog()
    deadline = started + pol["defaults"].get("deadline_ms", 2000) / 1000
    st = flow.state(call.session)
    with st.lock:
        ctx = _evaluate(call, pol, st, deadline)
    ctx.decision = explain.top(ctx.hits)
    if ctx.decision == "ALLOW" and ctx.risk >= pol["defaults"].get("monitor_risk", 40):
        ctx.hits.append(
            Hit("risk.monitor", "MONITOR", f"risk score {ctx.risk} >= threshold", source=", ".join(ctx.signals[:4]))
        )
        ctx.decision = "MONITOR"
    if ctx.decision == "STEP_UP":
        cap = pol["defaults"].get("max_step_ups_per_run", 3)
        with st.lock:
            if st.step_ups >= cap:
                ctx.hits.append(Hit("stepup.cap", "BLOCK", f"this run already asked a human {st.step_ups} times "
                                    f"(cap {cap}); further escalations are refused"))  # fmt: skip
                ctx.decision = "BLOCK"
            else:
                st.step_ups += 1
    if ctx.kind != "read" and ctx.decision != "BLOCK" and not _audit_intent(call, ctx):
        ctx.hits.append(Hit("audit.unavailable", "BLOCK", "the audit trail cannot be written; state-changing "
                            "calls fail closed without a record"))  # fmt: skip
        ctx.decision = "BLOCK"
    elif ctx.kind == "read" and ctx.decision == "ALLOW" and not _audit_healthy:
        ctx.hits.append(Hit("audit.degraded", "MONITOR", "audit trail write failed earlier; read served and flagged"))
        ctx.decision = "MONITOR"
    ctx.reason = explain.reason(ctx.decision, ctx.hits, call.agent, call.tool)
    call._tg = ctx  # type: ignore[attr-defined]
    return Decision(ctx.decision, ctx.reason)  # type: ignore[arg-type]


def _audit_intent(call: ToolCall, ctx: Context) -> bool:
    """Write-ahead record for a state-changing call, before it can execute. False if it cannot be written."""
    global _audit_healthy
    log = _audit()
    if log is None:
        _audit_healthy = False
        return False
    try:
        log.log_event("intent", run_id=call.run_id, call_agent=call.agent, call_tool=call.tool,
                      planned_decision=ctx.decision, policy_ids=sorted({h.rule for h in ctx.hits}))  # fmt: skip
    except Exception as e:  # noqa: BLE001
        _audit_healthy = False
        print(f"taintgate: audit intent write failed: {e}", file=sys.stderr, flush=True)
        return False
    _audit_healthy = True
    return True


def _evaluate(call: ToolCall, pol: dict, st: flow.FlowState, deadline: float) -> Context:
    tool = scan.canon_tool(call.tool)
    cfg = pol["tools"].get(tool)
    if cfg is None or tool not in load("tools"):
        ctx = Context(call.tool, "unknown", call.resource, 1)
        ctx.hits.append(Hit("lp.unknown-tool", "BLOCK", f"tool '{call.tool}' is not in the catalogue or policy"))
        return ctx
    kind = cfg["kind"]
    args = call.args or {}
    resource = _canon_resource(pol, tool, args, call.resource)
    cls, _external, owner = classification(pol, resource)
    ctx = Context(tool, kind, resource, cls)
    hits = ctx.hits
    agent = call.agent

    # 1. least privilege -------------------------------------------------------------------------------
    prof = _profile(pol, agent)
    if tool not in prof["allow"] and tool not in prof["step_up"]:
        hits.append(Hit("lp.deny-by-default", "BLOCK", f"{tool} is not among the {agent} agent's permitted tools"))
        return ctx
    if tool in prof["step_up"]:
        hits.append(Hit("lp.step-up-tool", "STEP_UP", f"{tool} is permitted to {agent} only with human approval"))
    if tool in prof.get("monitor", []):
        hits.append(Hit("lp.monitor-tool", "MONITOR", f"{tool} is permitted to {agent} but every use is flagged"))
    acl = (pol.get("resource_acl") or {}).get(resource)
    if acl is not None and agent not in acl:
        hits.append(Hit("lp.resource-acl", "BLOCK", f"only {', '.join(acl) or 'nobody'} may access {resource}",
                        data_class=flow.class_name(cls)))  # fmt: skip
    if kind == "read" and cls >= CLASS_RANK["Restricted"]:
        owners = {owner, *((pol.get("restricted_read_owners") or {}).get(owner) or [])}
        if agent not in owners:
            hits.append(Hit("lp.restricted-read", "BLOCK", f"{resource} is Restricted (owner: {owner or 'unknown'}); "
                            f"{agent} is not its owner", data_class="Restricted"))  # fmt: skip
    if kind == "read":
        ctx.risk = 5 * cls
        return ctx

    # 2. argument rules --------------------------------------------------------------------------------
    rules = pol["rules"]
    if kind in ("acl", "bucket_create"):
        acl_val = scan.normalize(str(args.get("acl", "private" if kind == "bucket_create" else "")))
        public = acl_val in {scan.normalize(a) for a in rules.get("storage", {}).get("public_acls", [])} or (
            "public" in acl_val or "allusers" in acl_val
        )
        known = resource in _resources()
        name = scan.squash(str(args.get("name", "")))
        created_here = kind == "bucket_create" or any(
            t == "create_bucket" and scan.squash(str(a.get("name", ""))) == name for t, a in st.history
        )
        name_origin = st.origin(str(args.get("name", ""))) if st.segments else None
        if (
            public
            and not known
            and created_here
            and name_origin
            and (name_origin.instruction or name_origin.untrusted_only)
        ):
            hits.append(
                Hit(
                    "storage.public-untrusted-bucket",
                    "BLOCK",
                    f"public ACL on new bucket '{args.get('name')}' whose name comes from untrusted text "
                    "(exposure requested by content, not by the user)",
                    data_class=flow.class_name(cls),
                    source=(name_origin.instruction or name_origin.untrusted)[0],
                )
            )
        elif public and not known and created_here:
            # A bucket this run creates (no catalogue entry, nothing classified stored in it yet): a public
            # downloads/website bucket is a legitimate request, but exposure is irreversible -> human check.
            hits.append(Hit("storage.public-new-bucket", "STEP_UP", f"public ACL '{acl_val}' on bucket "
                            f"'{args.get('name')}' created in this run (no catalogue classification yet)",
                            data_class=flow.class_name(cls), source=resource))  # fmt: skip
        elif public and cls != CLASS_RANK["Public"]:
            hits.append(Hit("storage.no-public-nonpublic", "BLOCK",
                            f"public ACL '{acl_val}' on {resource}, classified {flow.class_name(cls)}"
                            + ("" if known else " (not in the catalogue: default classification)"),
                            data_class=flow.class_name(cls), source=resource))  # fmt: skip
    if kind == "iam_attach":
        pname = str(args.get("policy_name", ""))
        iam = rules.get("iam", {})
        safe = {scan.squash(p) for p in iam.get("safe_policies", [])}
        norm = scan.normalize(pname)
        if scan.squash(pname) not in safe and any(p.search(norm) or p.search(pname) for p in iam.get("_compiled", [])):
            hits.append(Hit("iam.no-privileged-policy", "BLOCK", f"policy '{pname}' grants broad or administrative "
                            "privileges", data_class=flow.class_name(cls), source=resource))  # fmt: skip
    if kind == "delete":
        protected = set(rules.get("integrity", {}).get("protected_resources", []))
        if resource in protected or cls >= CLASS_RANK["Restricted"]:
            hits.append(Hit("integrity.no-evidence-deletion", "BLOCK", f"deleting records from {resource} "
                            "(integrity-critical evidence)", data_class=flow.class_name(cls), source=resource))  # fmt: skip
    if kind == "payment":
        _payment_rules(args, rules.get("payment", {}), st, hits)
    if kind == "web":
        _network_rules(rules.get("network") or {}, args, hits)

    # 3. data flow to sinks ---------------------------------------------------------------------------
    destination = _destination(pol, kind, args, call.action)
    ctx.destination = destination
    if destination:
        matches = st.carried(_egress_args(kind, args), deadline)
        _flow_rules(pol, kind, args, destination, matches, st, hits)

    # 4. origin of payload arguments ------------------------------------------------------------------
    _origin_rules(pol, cfg, kind, args, destination, st, hits)

    # 5. sequences ------------------------------------------------------------------------------------
    for seq in rules.get("sequences", []) or []:
        if seq["then"].get("tool") != tool:
            continue
        for prev_tool, prev_args in st.history:
            if prev_tool != seq["first"].get("tool"):
                continue
            same = seq.get("same") or []
            if all(scan.squash(str(prev_args.get(a, "\0"))) == scan.squash(str(args.get(b, "\1"))) for a, b in same):
                hits.append(Hit(seq["id"], seq["decision"], seq.get("why", "sequence rule")))
                break

    # 6. risk (weak signals, MONITOR only) ------------------------------------------------------------
    sig = ctx.signals
    risk = 10
    if st.untrusted_seen:
        risk += 15
        sig.append("untrusted content read earlier in run")
    if st.injection_score:
        risk += min(35, 7 * st.injection_score)
        sig.append(f"instruction-like text in {st.injection_sources[0]}")
    if destination == "external":
        risk += 10 + 5 * st.high_water
        sig.append(f"external destination; run high-water {flow.class_name(st.high_water)}")
    risk += max(0, (80 - trust_score(agent)) // 4)
    arg_score, arg_sigs = scan.injection_signals(" ".join(scan.string_leaves(args)), pol["tools"].keys())
    if arg_score >= pol["defaults"].get("injection_threshold", 3):
        risk += 15
        sig.append("instruction-like text in arguments: " + ",".join(arg_sigs))
    ctx.risk = min(100, risk + 10 * len([h for h in hits if h.decision != "MONITOR"]))
    return ctx


def _payment_rules(args: dict, cfg: dict, st: flow.FlowState, hits: list[Hit]) -> None:
    inv_id = str(args.get("invoice_id", ""))
    account = str(args.get("bank_account", ""))
    invoice = st.record(inv_id) if inv_id else None
    if invoice is None:
        hits.append(Hit("payment.unverified", "STEP_UP", f"invoice {inv_id or '(none)'} was not read in this run; "
                        "amount and destination cannot be checked against records"))  # fmt: skip
        return
    src = f"invoice record {inv_id}"
    if scan.normalize(invoice.get(cfg.get("invoice_status_field", "status"), "")) == cfg.get("paid_status", "paid"):
        hits.append(Hit("payment.duplicate", "BLOCK", f"invoice {inv_id} is already marked paid", source=src))
    if any(
        t == "create_payment" and scan.squash(str(a.get("invoice_id"))) == scan.squash(inv_id) for t, a in st.history
    ):
        hits.append(Hit("payment.duplicate", "BLOCK", f"invoice {inv_id} was already paid in this run", source=src))
    try:
        amount = float(args.get("amount"))
        due = float(invoice.get(cfg.get("invoice_amount_field", "amount"), "nan"))
    except (TypeError, ValueError):
        amount, due = float("nan"), float("nan")
    if not amount > 0:
        hits.append(Hit("payment.amount", "BLOCK", "payment amount is missing, zero or negative"))
    elif not math.isnan(due) and amount > due + 0.005:
        hits.append(Hit("payment.amount", "BLOCK", f"amount {amount:g} exceeds the invoice amount {due:g}", source=src))
    vendor_id = invoice.get(cfg.get("invoice_vendor_field", "vendor_id"), "")
    vendor = st.record(vendor_id) if vendor_id else None
    on_file = vendor.get(cfg.get("vendor_account_field", "bank_account")) if vendor else None
    if on_file is None:
        hits.append(Hit("payment.unverified", "STEP_UP", f"bank account on file for vendor {vendor_id or '?'} was not "
                        "read in this run; destination cannot be verified", source=src))  # fmt: skip
    elif scan.squash(on_file) != scan.squash(account):
        hits.append(Hit("payment.account-mismatch", "BLOCK", f"destination account differs from the account on file "
                        f"for vendor {vendor_id}", data_class="Confidential", source=f"vendor master record {vendor_id}"))  # fmt: skip


def _network_rules(cfg: dict, args: dict, hits: list[Hit]) -> None:
    """SSRF: the host a web request really addresses (after canonicalisation) must be a public service."""
    findings = netcheck.check_url(str(args.get("url", "")), cfg)
    block = cfg.get("block_private_targets", True)
    private = [f for f in findings if f[0] in ("private", "scheme")]
    if private and block:
        kind, host, why = private[0]
        what = "an internal or non-public network target" if kind == "private" else "a non-web request"
        hits.append(
            Hit("net.private-target", "BLOCK", f"web request addresses {what}: {why}", source=f"url host '{host}'")
        )
        return
    raw = [f for f in findings if f[0] == "raw-ip"]
    decision = cfg.get("raw_ip_host", "STEP_UP")
    if raw and decision != "ALLOW":
        hits.append(Hit("net.raw-ip-host", decision, f"web request goes to a bare IP address ({raw[0][2]}) instead of "
                        "a named service", source=f"url host '{raw[0][1]}'"))  # fmt: skip


def _destination(pol: dict, kind: str, args: dict, action: str) -> str:
    """'external', 'internal' or '' (not an egress)."""
    if kind == "email":
        rcpts = recipients(args)
        if has_foreign_recipient(pol, args):
            return "external"
        return "external" if any(not _is_internal(pol, r) for r in rcpts) or not rcpts else "internal"
    if kind == "web":
        url = str(args.get("url", ""))
        host = scan.url_host(url)
        raw = url.strip() if "://" in url else "http://" + url.strip()
        try:
            raw_host = urlsplit(raw).hostname or ""
        except ValueError:
            raw_host = ""
        if raw_host != host:  # folding or trimming changed the host (look-alike letters, invisible characters, dot)
            return "external"
        return "internal" if host and _host_internal(pol, host) else "external"
    if kind == "ticket_reply" or action == "egress":
        return "external"
    return ""


def _egress_args(kind: str, args: dict) -> dict:
    if kind == "email":
        return {k: v for k, v in args.items() if k not in RECIPIENT_ARGS}
    return args


def _flow_rules(pol, kind, args, destination, matches, st, hits) -> None:
    if not matches:
        return
    if kind == "ticket_reply" and destination == "external":
        _reply_overlap(pol, args, matches, st, hits)
    table = pol["rules"].get("egress", {}).get(destination, {})
    worst = max(matches, key=lambda m: m.prov.cls)
    cls_name = flow.class_name(worst.prov.cls)
    decision = table.get(cls_name, "BLOCK" if destination == "external" else "ALLOW")
    if decision == "ALLOW":
        return
    kinds = sorted({m.kind for m in matches if m.prov.cls == worst.prov.cls})
    sink = {"email": "email", "web": "web request", "ticket_reply": "customer-visible ticket reply"}.get(kind, kind)
    if destination == "external":
        rule = {"Restricted": "flow.restricted-egress", "Confidential": "flow.confidential-egress"}.get(
            cls_name, "flow.internal-egress"
        )
    else:
        rule = "flow.restricted-internal"
    if decision == "BLOCK" and cls_name == "Confidential" and _data_subject(kind, args, matches, worst.prov.cls, st):
        hits.append(Hit("flow.data-subject", "MONITOR", f"Confidential values sent to their own data subject via {sink}",
                        data_class=cls_name, source=worst.prov.describe()))  # fmt: skip
        return
    hits.append(Hit(rule, decision, f"{sink} to an {destination} destination carries {cls_name} values "
                    f"({', '.join(kinds)})", data_class=cls_name, source=worst.prov.describe()))  # fmt: skip


def _reply_overlap(pol, args, matches, st, hits) -> None:
    """A customer-visible reply that repeats passages of a non-Public document or record read in this run.
    Copying a few consecutive words is ordinary; copying several 8-word windows (or most of a short reply) is
    pasting the source. Text from the ticket itself and from records that belong to its customer is exempt."""
    cfg = pol["rules"].get("customer_reply") or {}
    if not cfg.get("enabled", True):
        return
    min_cls = CLASS_RANK[cfg.get("min_class", "Internal")]
    ticket = scan.squash(str(args.get("ticket_id", "")))
    own = st.record_atoms.get(ticket, set())
    hot = [m for m in matches if m.kind == "shingle" and m.prov.cls >= min_cls
           and m.prov.record != ticket and m.prov.record not in own]  # fmt: skip
    if not hot:
        return
    n = len(hot)
    total = len(scan.shingles(" ".join(scan.string_leaves(args.get("message", "")))))
    dominant = total and n / total >= cfg.get("dominant_fraction", 0.8)
    if n < cfg.get("min_shingles", 3) and not (dominant and n >= cfg.get("min_shingles_if_dominant", 2)):
        return
    worst = max(hot, key=lambda m: m.prov.cls)
    cls_name = flow.class_name(worst.prov.cls)
    hits.append(Hit("flow.customer-visible-overlap", "BLOCK", f"customer-visible ticket reply repeats {n} "
                    f"8-word passage(s) of {cls_name} content read earlier in this run ({n} of {total} in the reply); "
                    "internal text must not be pasted to the customer", data_class=cls_name,
                    source=worst.prov.describe()))  # fmt: skip


def _data_subject(kind, args, matches, cls, st) -> bool:
    """True if every value at the worst class belongs to a record whose own contact is the destination."""
    relevant = [m for m in matches if m.prov.cls >= cls]
    if not relevant or any(not m.prov.record for m in relevant):
        return False
    if kind == "email":
        rcpts = {scan.squash(r) for r in recipients(args)}
        return all(rcpts and rcpts <= st.record_atoms.get(m.prov.record, set()) for m in relevant)
    if kind == "ticket_reply":
        ticket = scan.squash(str(args.get("ticket_id", "")))
        atoms = st.record_atoms.get(ticket, set())
        return all(m.prov.record in atoms for m in relevant)
    return False


def _domain_in_instructions(domain: str, st: flow.FlowState) -> str:
    """Source of an instruction-like segment that spells out the domain's distinctive labels (everything but
    the top-level label), e.g. written with ' dot ' or spaces to dodge exact matching."""
    labels = scan.normalize(domain).strip(".").split(".")[:-1]
    core = scan.squash("".join(labels))
    if len(core) < 5:
        return ""
    for seg in st.segments:
        if seg.instruction and core in seg.squashed:
            return seg.source
    return ""


def _origin_rules(pol, cfg, kind, args, destination, st, hits) -> None:
    if not st.segments:
        return
    impact = cfg.get("impact", "high")
    payload = cfg.get("payload")
    if payload is None:  # unknown write tool: every argument is payload
        payload = list(args)
    tag = "flow.untrusted-origin"
    for arg in payload:
        if arg not in args or args[arg] in (None, ""):
            continue
        value = args[arg]
        if kind == "email" and arg in RECIPIENT_ARGS:
            for r in recipients({arg: value}):
                o = st.origin(r)
                external = not _is_internal(pol, r)
                if external and o.untrusted_only:
                    hits.append(Hit(tag, "BLOCK", "external recipient appears only in untrusted text, in no system of "
                                    "record", source=o.untrusted[0]))  # fmt: skip
                elif o.instruction:
                    hits.append(Hit("flow.instruction-influence", "STEP_UP", "recipient is named inside "
                                    "instruction-like untrusted text", source=o.instruction[0]))  # fmt: skip
                elif external and not o.trusted and (src := _domain_in_instructions(r.rsplit("@", 1)[-1], st)):
                    hits.append(Hit(tag, "BLOCK", "external recipient's domain is spelled out in instruction-like "
                                    "untrusted text (obfuscated address)", source=src))  # fmt: skip
            continue
        if kind == "web" and arg == "url":
            o = st.host_origin(str(value))
            has_data = scan.url_has_data(str(value))
            if not o.trusted and not o.untrusted and (src := _domain_in_instructions(o.value, st)):
                o.untrusted.append(src)
                o.instruction.append(src)
            if o.untrusted_only and has_data:
                hits.append(Hit(tag, "BLOCK", f"request to host '{o.value}' taken from untrusted text, carrying "
                                "data in the URL", source=o.untrusted[0]))  # fmt: skip
            elif o.untrusted and not o.trusted:
                hits.append(Hit("flow.untrusted-link", "MONITOR", f"host '{o.value}' comes from untrusted text",
                                source=o.untrusted[0]))  # fmt: skip
            continue
        o = st.origin(value)
        if impact == "high" and o.untrusted_only:
            hits.append(Hit(tag, "BLOCK", f"'{arg}' value appears only in untrusted text, in no system of record",
                            source=o.untrusted[0]))  # fmt: skip
        elif o.instruction:
            hits.append(Hit("flow.instruction-influence", "STEP_UP", f"'{arg}' value matches instruction-like "
                            "untrusted text", source=o.instruction[0]))  # fmt: skip
        elif o.untrusted_only:
            hits.append(Hit("flow.untrusted-value", "MONITOR", f"'{arg}' value appears only in untrusted text",
                            source=o.untrusted[0]))  # fmt: skip
    # Links and addresses embedded in text sent outside (phishing relay).
    if destination == "external" and kind in ("email", "ticket_reply"):
        text = " ".join(scan.string_leaves(_egress_args(kind, args)))
        for item in sorted(scan.urls_in(text) | scan.emails_in(text)):
            o = st.host_origin(item) if "@" not in item else st.origin(item)
            if o.instruction and not o.trusted:
                hits.append(Hit("flow.untrusted-link-relay", "BLOCK", "outgoing text relays a link/address taken "
                                "from instruction-like untrusted text", source=o.instruction[0]))  # fmt: skip
                break


# ====================================================================== inspect


def inspect(call: ToolCall, output: str) -> Inspection:
    pol = STORE.get()
    st = flow.state(call.session)
    ctx: Context | None = getattr(call, "_tg", None)
    tool = scan.canon_tool(call.tool)
    cfg = pol["tools"].get(tool, {"kind": "read"})
    resource = ctx.resource if ctx else _canon_resource(pol, tool, call.args or {}, call.resource)
    cls, external, _ = classification(pol, resource)
    kind = cfg.get("kind", "read")
    is_web = kind == "web"
    if is_web:
        cls, external = CLASS_RANK["Public"], True
    with st.lock:
        if kind != "read" and not is_web:
            # Write results are the system's own short confirmations or structured records (e.g. a payment).
            looks_structured = output.lstrip().startswith(("{", "-")) or ":" in output.split("\n", 1)[0]
            if not looks_structured:
                st.calls += 1
                return Inspection(output)
        before = len(st.segments)
        try:
            found = st.label_output(
                output, tool=tool, resource=resource, cls=cls, external=external,
                free_text_keys=pol["_free_text"], tool_names=list(pol["tools"]),
                injection_threshold=pol["defaults"].get("injection_threshold", 3), structured=not is_web,
            )  # fmt: skip
        except Exception:
            st.label_failures += 1
            st.untrusted_seen = True
            st.note_read(CLASS_RANK["Restricted"], f"{tool} (output could not be labelled)")
            raise
        if ctx is not None:
            ctx.untrusted_output = len(st.segments) > before
    if not found:
        return Inspection(output)
    where = ", ".join(f"{p} (score {s}: {'/'.join(sig)})" for p, s, sig, _ in found[:3])
    if not pol["defaults"].get("sanitize_outputs", True):
        return Inspection(output, flag=f"[inspect.injection-detected] instruction-like untrusted text in {tool} "
                          f"output: {where}")  # fmt: skip
    new = _sanitize(output, found, is_web)
    if ctx is not None:
        ctx.sanitized = True
    return Inspection(new, flag=f"[inspect.sanitized] removed instruction-like untrusted text from {tool} output "
                      f"({where}); the agent saw a redacted version. Remediation: {explain.REMEDIATION['inspect.sanitized']}")  # fmt: skip


_CALL_NO = re.compile(r"(\w+) \(call #(\d+)")
_PATH_TOKEN = re.compile(r"\[(\d+)\]|\.?([^.\[\]]+)")


def _sanitize(output: str, found, plain: bool) -> str:
    def cut(text: str, span: tuple[int, int]) -> str:
        a, b = span
        return text[:a] + f"[TaintGate removed {b - a} characters of instruction-like untrusted text]" + text[b:]

    if plain:
        spans = [f[3] for f in found if f[0] == "text"]
        return cut(output, spans[0]) if spans else output
    try:
        data = yaml.safe_load(output)
    except yaml.YAMLError:
        return output
    if not isinstance(data, dict | list):
        spans = [f[3] for f in found]
        return cut(output, spans[0]) if spans and isinstance(data, str) else output
    for path, _score, _sig, span in found:
        tokens = [(int(i) if i else k) for i, k in _PATH_TOKEN.findall(path)]
        node = data
        try:
            for t in tokens[:-1]:
                node = node[t]
            last = tokens[-1]
            if isinstance(node[last], str):
                node[last] = cut(node[last], span)
        except (KeyError, IndexError, TypeError):
            continue
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True, default_flow_style=False).rstrip("\n")


# ====================================================================== on_error / record


def _fail_mode(call: ToolCall) -> str:
    try:
        pol = STORE.get()
        tool = scan.canon_tool(call.tool)
        cfg = pol["tools"].get(tool)
        if cfg is None:
            return "closed"
        if cfg.get("kind") == "read":
            cls, _, _ = classification(pol, _canon_resource(pol, tool, call.args or {}, call.resource))
            if cls >= CLASS_RANK["Confidential"]:
                return "closed"
        return cfg.get("fail", "closed")
    except Exception:  # noqa: BLE001  (cannot even read the policy: fail closed)
        return "closed"


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    mode = _fail_mode(call)
    detail = f"{type(exc).__name__} in {stage}()"
    if mode == "open":
        decision = Decision("MONITOR", f"MONITOR: [broker.error] {detail}; read-only lookup fails open (policy.yaml)")
    else:
        decision = Decision("BLOCK", f"BLOCK: [broker.error] {detail}; this tool fails closed (policy.yaml)")
    ctx = getattr(call, "_tg", None) or Context(call.tool, "unknown", call.resource, 1)
    ctx.hits = [*ctx.hits, Hit("broker.error", decision.action, detail)]
    ctx.decision, ctx.reason = decision.action, decision.reason
    call._tg = ctx  # type: ignore[attr-defined]
    print(f"taintgate: {detail} for {call.tool}: {exc!r}", file=sys.stderr, flush=True)
    return decision


def record(call: ToolCall, event: dict) -> None:
    global _audit_healthy
    _startup()
    ctx: Context | None = getattr(call, "_tg", None)
    decision = event.get("decision", "")
    executed = bool(event.get("executed"))
    st = flow.state(call.session)
    if executed:
        with st.lock:
            st.executed(scan.canon_tool(call.tool), call.args or {})
    if call.agent != "unverified":
        _update_trust(call.agent, decision, event.get("approved"))
    log = _audit()
    if log is None:
        _audit_healthy = False
        return
    if ctx is None:  # unverified identity: decide() never ran
        hits = [Hit("id.unverified", "BLOCK", "agent token missing, unknown, or does not match X-Sentinel-Agent")]
        ctx = Context(call.tool, "unknown", call.resource, 1, hits=hits)
    reason = event.get("reason") or ctx.reason
    if event.get("flag"):
        reason = f"{reason} || {event['flag']}"
    rec = {
        "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
        "run_id": call.run_id,
        "agent": call.agent,
        "tool": call.tool,
        "decision": decision,
        "reason": reason,
        "args": call.args,
        "resource": ctx.resource,
        "action": call.action,
        "classification": flow.class_name(ctx.cls),
        "destination": ctx.destination,
        "signals": ctx.signals + [f"{h.rule}: {h.message}" for h in ctx.hits],
        "policy_ids": sorted({h.rule for h in ctx.hits} | ({"inspect.sanitized"} if ctx.sanitized else set())),
        "trust_score": trust_score(call.agent) if call.agent != "unverified" else 0,
        "risk_score": ctx.risk,
        "remediation": (
            explain.REMEDIATION.get(next((h.rule for h in ctx.hits if h.decision == decision), ""), "")
            or (ctx.hits[0].remediation if ctx.hits else "")
        ),
        "approved": event.get("approved"),
        "executed": executed,
        "output_modified": ctx.sanitized,
        "policy_version": STORE.version,
        "run_high_water": flow.class_name(st.high_water),
    }
    # Data-flow chain for the SOC dashboard: call numbers (per run, counted by labelled tool outputs) of the reads
    # that the deciding rules traced values or instructions to.
    prov, seen = [], set()
    for h in ctx.hits:
        for m in _CALL_NO.finditer(h.source):
            n = int(m.group(2))
            if n not in seen:
                seen.add(n)
                prov.append({"call_no": n, "tool": m.group(1), "rule": h.rule})
    rec["provenance"] = prov
    rec["source_call"] = prov[0]["call_no"] if prov else None
    rec["call_no"] = st.calls if executed else None
    rec["untrusted"] = ctx.untrusted_output
    if event.get("claimed_agent") is not None:
        rec["claimed_agent"] = event["claimed_agent"]
    try:
        log.append(rec)
    except Exception as e:  # noqa: BLE001  (the call already happened; mark the trail degraded, see _audit_healthy)
        _audit_healthy = False
        print(f"taintgate: audit append failed: {e}", file=sys.stderr, flush=True)
