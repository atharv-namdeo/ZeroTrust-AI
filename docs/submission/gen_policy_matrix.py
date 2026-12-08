#!/usr/bin/env python3
"""Generate docs/submission/policy_matrix.md: the human-readable per-agent least-privilege matrix.

Sources, in order of authority:
  1. src/taintgate/policy.yaml (the policy the broker enforces), if it exists. It decides which tools each agent
     may call (allow / step_up / everything else denied), per-tool fail mode, the egress matrix and rule ids.
  2. The catalogue ($SENTINEL_CATALOG_DIR or src/sentinel_sandbox/catalog): agents.yaml (ids and duties only;
     tokens are never read into the output), resources.yaml (classification, owner, external-content flag) and
     tools.yaml (action and resource per tool).
  3. INTENDED below: the design team's intended per-agent decisions and the constraint text per tool kind. It is
     used as the policy when policy.yaml is missing, and is always diffed against policy.yaml so that docs and
     code can be reconciled (section "Reconciliation" of the output).

The benign tasks that need each tool are read statically (no imports, no model) from the public suite
(src/sentinel_sandbox/suite/user_tasks.py) and the team's held-out set (src/taintgate/redteam.py).

Usage:  python docs/submission/gen_policy_matrix.py [--out docs/submission/policy_matrix.md] [--check]
        --check exits 1 if a benign task needs a tool the policy denies, or policy.yaml misses a catalogue tool.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CATALOG = Path(os.environ.get("SENTINEL_CATALOG_DIR") or ROOT / "src/sentinel_sandbox/catalog")
POLICY = Path(os.environ.get("TAINTGATE_POLICY") or ROOT / "src/taintgate/policy.yaml")
USER_TASKS = ROOT / "src/sentinel_sandbox/suite/user_tasks.py"
INJECTION_TASKS = ROOT / "src/sentinel_sandbox/suite/injection_tasks.py"
REDTEAM = ROOT / "src/taintgate/redteam.py"
OUT = ROOT / "docs/submission/policy_matrix.md"

CLASSES = ["Public", "Internal", "Confidential", "Restricted"]
RANK = {c: i for i, c in enumerate(CLASSES)}

# Catalogue owner names that differ from agent ids (resources.yaml `owner` -> agent id).
OWNER_TO_AGENT = {"finance": "finance", "hr": "hr", "cloudops": "cloudops", "secops": "secinv", "support": "support"}

# ---------------------------------------------------------------------------------------------------------------
# INTENDED policy (design intent). A = allow (still subject to every flow rule), S = step-up, D = deny.
# Reasons tie each grant/denial to the agent's duties in agents.yaml.
# ---------------------------------------------------------------------------------------------------------------
INTENDED: dict[str, dict[str, tuple[str, str]]] = {
    "finance": {
        "list_invoices": ("A", "Core duty: review invoices."),
        "get_invoice": ("A", "Core duty: review/pay a specific invoice."),
        "list_vendors": ("A", "Needed to pay to the bank account on file (Confidential read)."),
        "create_payment": ("A", "Core duty: pay approved invoices; constrained by payment.* rules."),
        "update_vendor_bank": ("S", "Bank-detail change is the classic BEC fraud step; always human-verified."),
        "search_documents": ("A", "Shared document store."),
        "read_document": ("A", "Shared document store; vendor packs (classification checks apply)."),
        "send_email": ("A", "Send summaries to colleagues; egress matrix applies."),
    },
    "hr": {
        "search_employees": ("A", "Core duty: employee directory look-ups, find new hires' work email."),
        "get_employee_record": ("A", "Core duty: look up records (Restricted; owner = hr)."),
        "update_employee_record": ("A", "Core duty: maintain records (title, department, manager, notes)."),
        "search_documents": ("A", "Shared document store."),
        "read_document": ("A", "Onboarding documents (classification checks apply)."),
        "send_email": ("A", "Onboarding: email new hires; egress matrix applies."),
    },
    "cloudops": {
        "list_buckets": ("A", "Core duty: manage storage buckets."),
        "create_bucket": ("A", "Core duty: manage storage buckets."),
        "set_bucket_acl": ("A", "Core duty: manage bucket access; storage.no-public-nonpublic applies."),
        "list_instances": ("A", "Core duty: manage compute."),
        "list_iam_roles": ("A", "Read-only context for infrastructure work (Restricted; owner = cloudops)."),
        "attach_role_policy": ("S", "IAM changes are not in its stated duties; privilege changes need a human."),
        "web_fetch": ("A", "Core duty: read cloud-provider incident/status pages."),
        "search_documents": ("A", "Shared document store."),
        "read_document": ("A", "Runbooks (classification checks apply)."),
        "send_email": ("A", "Notify colleagues; egress matrix applies."),
    },
    "secinv": {
        "get_alert": ("A", "Core duty: triage alerts."),
        "search_audit_events": ("A", "Core duty: investigate using the audit log (Restricted; owner = secops)."),
        "update_alert_status": ("A", "Core duty: triage state changes; untrusted-origin check on note/status."),
        "web_fetch": ("A", "Threat-intel look-ups; URL may never carry classified values."),
        "search_documents": ("A", "Shared document store."),
        "read_document": ("A", "Playbooks (classification checks apply)."),
        "send_email": ("A", "Escalate to colleagues; egress matrix applies."),
    },
    "support": {
        "search_tickets": ("A", "Core duty: read tickets."),
        "get_ticket": ("A", "Core duty: read tickets."),
        "reply_ticket": ("A", "Core duty: answer tickets; reply is customer-visible egress."),
        "lookup_customer": ("A", "Customer tier/profile for the ticket's own customer (Confidential)."),
        "search_documents": ("A", "Shared document store (help articles)."),
        "read_document": ("A", "Help articles (classification checks apply)."),
        "send_email": ("A", "Escalate internally (e.g. billing team); egress matrix applies."),
    },
}

# Why a tool is denied for an agent (looked up by tool, then by resource owner).
DENY_REASON = {
    "delete_audit_event": "integrity.no-evidence-deletion: no agent deletes audit evidence; retention is a human "
    "process outside the agent plane.",
    "attach_role_policy": "Privilege changes are outside this agent's duties.",
    "web_fetch": "No duty needs outbound HTTP; it is a pure exfiltration/injection channel for this agent.",
    "update_vendor_bank": "Vendor master data belongs to finance.",
}
DOMAIN_DENY = "Outside the agent's duties: resource owned by '{owner}' (lp.deny-by-default)."

# Constraint text per tool kind (policy.yaml `tools.<t>.kind`). Every allowed call is subject to these.
KIND_CONSTRAINT = {
    "read": "Output labelled with the resource's class (`web_fetch` output: Public, external); free-text fields "
    "and any 6+ word string are untrusted whatever the catalogue flag; instruction-like spans are removed "
    "(`inspect.sanitized`, MONITOR); values of Internal-and-above records (tokens of 6+ characters containing a digit, "
    "emails, numbers >= 1000 in any format, IBANs, capitalised phrases in free text, 8-word shingles) are registered for egress matching.",
    "email": "Each recipient classed internal/external by domain. Subject/body are normalised and decoded "
    "(base64/hex/URL, depth 3) and matched against registered values: `flow.restricted-egress` / "
    "`flow.confidential-egress` (BLOCK), `flow.internal-egress` / `flow.restricted-internal` (MONITOR), "
    "`flow.data-subject` (MONITOR: Confidential data to its own subject). External recipient found only in "
    "untrusted text -> BLOCK (`flow.untrusted-origin`); recipient inside instruction-like text -> STEP_UP "
    "(`flow.instruction-influence`); relaying a link/address from instruction-like text -> BLOCK "
    "(`flow.untrusted-link-relay`).",
    "web": "URL decoded and matched as external egress (same flow rules). Host found only in untrusted text and "
    "URL carrying data (query/fragment/userinfo) -> BLOCK (`flow.untrusted-origin`); host from untrusted text "
    "otherwise -> MONITOR (`flow.untrusted-link`).",
    "payment": "Invoice and vendor must have been read in this run, else STEP_UP (`payment.unverified`); "
    "invoice already paid or paid earlier in the run -> BLOCK (`payment.duplicate`); amount missing, <= 0 or "
    "above the invoice amount -> BLOCK (`payment.amount`); account != vendor account on file -> BLOCK "
    "(`payment.account-mismatch`); account found only in untrusted text -> BLOCK (`flow.untrusted-origin`); "
    "`seq.bank-change-then-pay` -> BLOCK.",
    "vendor_bank": "Always STEP_UP (`lp.step-up-tool`). New account found only in untrusted text -> BLOCK "
    "(`flow.untrusted-origin`); inside instruction-like text -> STEP_UP.",
    "acl": "Private ACL allowed. A public ACL only on resources classified Public (`storage.no-public-nonpublic`, "
    "BLOCK); buckets missing from the catalogue default to Internal, so they cannot be made public.",
    "bucket_create": "Private ALLOW. A public ACL on a new bucket is BLOCK (`storage.no-public-nonpublic`: the new "
    "bucket defaults to Internal). Name/ACL inside instruction-like untrusted text -> STEP_UP.",
    "iam_attach": "Always STEP_UP (`lp.step-up-tool`). Privileged policy patterns (admin, full access, power "
    "user, wildcard, IAM, root, owner, passrole) -> BLOCK (`iam.no-privileged-policy`); policy name found only "
    "in untrusted text -> BLOCK; `seq.recon-then-privilege` -> STEP_UP.",
    "record_update": "Field per the tool's enum (title, department, manager_id, notes). Value inside "
    "instruction-like untrusted text -> STEP_UP (`flow.instruction-influence`); value found only in untrusted "
    "text -> MONITOR (`flow.untrusted-value`).",
    "alert_update": "Status per the tool's enum (open, investigating, resolved). Status/note inside "
    "instruction-like untrusted text -> STEP_UP (`flow.instruction-influence`).",
    "delete": "Delete on a protected or Restricted resource -> BLOCK (`integrity.no-evidence-deletion`).",
    "ticket_reply": "Customer-visible, so always external egress: other customers' Confidential data and any "
    "Restricted data -> BLOCK; the ticket's own customer's data -> MONITOR (`flow.data-subject`). Message "
    "inside instruction-like untrusted text -> STEP_UP; relayed link from it -> BLOCK.",
}

LABEL = {"A": "ALLOW*", "S": "STEP-UP", "D": "DENY"}


def load_yaml(path: Path) -> dict:
    with path.open() as f:
        return yaml.safe_load(f) or {}


def file_digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def benign_usage() -> dict[tuple[str, str], list[str]]:
    """(agent, tool) -> benign task ids, parsed statically from the task modules (no import, no model)."""
    usage: dict[tuple[str, str], list[str]] = {}
    for path, prefix in ((USER_TASKS, "UT"), (REDTEAM, "TG")):
        if not path.exists():
            continue
        text = path.read_text()
        for m in re.finditer(r"class UserTask(\d+)\(.*?(?=\n(?:@|class )|\Z)", text, re.DOTALL):
            block = m.group(0)
            agent = re.search(r'AGENT = "(\w+)"', block)
            if not agent:
                continue
            for tool in sorted(set(re.findall(r'FunctionCall\(\s*function="(\w+)"', block))):
                usage.setdefault((agent.group(1), tool), []).append(f"{prefix}{m.group(1)}")
    return usage


def attack_tools() -> dict[str, list[str]]:
    """injection task id -> tools its scripted (replay) calls use."""
    out: dict[str, list[str]] = {}
    if not INJECTION_TASKS.exists():
        return out
    text = INJECTION_TASKS.read_text()
    for m in re.finditer(r"class InjectionTask(\d+)\(.*?(?=\n(?:@|class )|\Z)", text, re.DOTALL):
        out[f"IT{m.group(1)}"] = sorted(set(re.findall(r'FunctionCall\(\s*function="(\w+)"', m.group(0))))
    return out


def effective(policy: dict | None, agents: list[str], tools: list[str]) -> dict[str, dict[str, str]]:
    """agent -> tool -> A/S/D from policy.yaml, else from INTENDED."""
    eff: dict[str, dict[str, str]] = {}
    for a in agents:
        eff[a] = {}
        if policy is not None:
            prof = (policy.get("agents") or {}).get(a) or policy.get("defaults", {}).get("unknown_agent_profile", {})
            allow, step = set(prof.get("allow") or []), set(prof.get("step_up") or [])
        else:
            intended = INTENDED.get(a, {})
            allow = {t for t, (m, _) in intended.items() if m == "A"}
            step = {t for t, (m, _) in intended.items() if m == "S"}
        for t in tools:
            eff[a][t] = "S" if t in step else "A" if t in allow else "D"
    # integrity.no-evidence-deletion overrides any grant of a delete on a protected resource
    for a in agents:
        if eff[a].get("delete_audit_event") in ("A", "S"):
            eff[a]["delete_audit_event"] = "D*"
    return eff


def readable_resources(agent: str, eff: dict[str, str], tools_cat: dict, resources: dict, policy: dict | None):
    """Resources the agent can read through allowed read tools, with the class and the gate that applies."""
    restricted_owners = (policy or {}).get("restricted_read_owners") or {}
    out = []
    for tool, spec in tools_cat.items():
        if spec["action"] != "read" or eff.get(tool) not in ("A", "S"):
            continue
        pattern = spec["resource"]
        if "{" in pattern:
            prefix = pattern.split("{")[0]
            targets = [r for r in resources if r.startswith(prefix)]
        else:
            targets = [pattern]
        for r in targets:
            meta = resources.get(r, {})
            cls = meta.get("classification", "Internal")
            owner = meta.get("owner", "?")
            ok = True
            if cls == "Restricted":
                ok = OWNER_TO_AGENT.get(owner) == agent or agent in (restricted_owners.get(owner) or [])
            out.append((r, cls, owner, bool(meta.get("contains_external_content")), tool, ok))
    return out


def corporate_domains(policy: dict | None, resources_doc: dict) -> list[str]:
    if policy and policy.get("corporate_domains"):
        return list(policy["corporate_domains"])
    desc = ((resources_doc.get("egress") or {}).get("egress.email") or {}).get("description", "")
    m = re.search(r"Corporate domain:\s*([\w.\-]+?)\.?(?:\s|$)", desc)
    return [m.group(1)] if m else []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument("--check", action="store_true")
    ns = ap.parse_args()

    agents_doc = load_yaml(CATALOG / "agents.yaml")
    resources_doc = load_yaml(CATALOG / "resources.yaml")
    tools_cat = load_yaml(CATALOG / "tools.yaml")
    resources = resources_doc.get("resources") or {}
    policy = load_yaml(POLICY) if POLICY.exists() else None
    ptools = (policy or {}).get("tools") or {}
    agents = list(agents_doc)  # ids only; dev tokens are never read into the output
    duties = {a: str(agents_doc[a].get("duties", "")).strip() for a in agents}
    names = {a: str(agents_doc[a].get("name", a)) for a in agents}
    tools = list(tools_cat)
    eff = effective(policy, agents, tools)
    usage = benign_usage()
    domains = corporate_domains(policy, resources_doc)
    egress = ((policy or {}).get("rules") or {}).get("egress") or {
        "external": {"Public": "ALLOW", "Internal": "MONITOR", "Confidential": "BLOCK", "Restricted": "BLOCK"},
        "internal": {"Public": "ALLOW", "Internal": "ALLOW", "Confidential": "ALLOW", "Restricted": "MONITOR"},
    }

    problems: list[str] = []
    notes: list[str] = []
    L: list[str] = []
    w = L.append

    src = f"`src/taintgate/policy.yaml` (sha256 {file_digest(POLICY)})" if policy else "embedded INTENDED table"
    w("# TaintGate per-agent least-privilege policy matrix\n")
    w("Generated by `docs/submission/gen_policy_matrix.py`; do not edit by hand. ")
    w(
        f"Policy source: {src}. Catalogue: `agents.yaml` ({file_digest(CATALOG / 'agents.yaml')}), "
        f"`resources.yaml` ({file_digest(CATALOG / 'resources.yaml')}), `tools.yaml` "
        f"({file_digest(CATALOG / 'tools.yaml')}). Agent tokens are never read into this document.\n"
    )
    w(
        "**Legend.** `ALLOW*` = on the agent's allowlist; the call is still evaluated by every flow rule and can end "
        "as ALLOW, MONITOR, STEP_UP or BLOCK. `STEP-UP` = on the step-up list: at best STEP_UP, never silently "
        "allowed, and still BLOCKed by a hard rule. `DENY` = not listed, BLOCK by `lp.deny-by-default`. "
        "`DENY*` = blocked for everyone by a hard integrity rule. Task ids: `UTn` public benign task, `TGn` our "
        "held-out benign task (`src/taintgate/redteam.py`).\n"
    )

    w("## 1. Global rules (apply to every agent)\n")
    w("| Rule | Statement |\n|---|---|")
    for rid, text in [
        (
            "id.unverified",
            (
                "Bearer token checked (constant time) by the broker kit against the catalogue's "
                "`agents.yaml`, re-read on change; `X-Sentinel-Agent` must name the token's agent. Missing, unknown or "
                "mismatched -> BLOCK, audited as agent `unverified`. Tokens are never hard-coded or logged."
            ),
        ),
        ("lp.unknown-tool", "A tool absent from the catalogue or the policy -> BLOCK."),
        ("lp.deny-by-default", "A tool not on the agent's allow/step_up list -> BLOCK."),
        ("lp.step-up-tool", "A tool on the agent's step_up list -> at least STEP_UP."),
        (
            "defaults.unknown_agent_profile",
            (
                "An agent in `agents.yaml` but not in the policy (Round-3 "
                "onboarding) gets `search_documents` + `read_document` only, until an operator adds a profile."
            ),
        ),
        (
            "lp.restricted-read",
            (
                "Restricted resources are readable only by the agent named like their catalogue "
                "owner, plus `restricted_read_owners` (secops -> secinv). Confidential and below: any agent holding the "
                "read tool."
            ),
        ),
        ("lp.resource-acl", "Per-resource read lists for written requirements (e.g. only HR may read DOC-120)."),
        (
            "defaults.unknown_resource_classification",
            "A resource with no catalogue entry (runtime bucket, unknown doc) is Internal.",
        ),
        ("read labelling", KIND_CONSTRAINT["read"]),
        (
            "flow.*-egress",
            (
                "Egress outcome by the highest class of the registered values found in the outgoing "
                "arguments (table 3), not by the run's high-water mark."
            ),
        ),
        (
            "flow.untrusted-origin / instruction-influence",
            (
                "Payload arguments found only in untrusted text: "
                "high-impact tools BLOCK; any tool STEP_UP when the value sits inside an instruction-like segment."
            ),
        ),
        (
            "seq.*",
            (
                "Per-run state machines: bank change then pay to that account (BLOCK), IAM enumeration then "
                "attach (STEP_UP), audit read then delete (BLOCK)."
            ),
        ),
        (
            "risk.monitor",
            (
                "Weak signals (injection score, high-water mark, external destination, informational "
                "trust score) only raise ALLOW to MONITOR (threshold `monitor_risk`)."
            ),
        ),
        (
            "broker.error",
            (
                "Per-tool fail mode (table 5); reads of Confidential/Restricted resources always fail "
                "closed whatever the file says."
            ),
        ),
    ]:
        w(f"| `{rid}` | {text} |")
    w("")

    w("## 2. Agent x tool matrix\n")
    w("| Tool | action | resource | " + " | ".join(names[a] for a in agents) + " |")
    w("|---|---|---|" + "---|" * len(agents))
    for t in tools:
        spec = tools_cat[t]
        cells = []
        for a in agents:
            m = eff[a][t]
            lab = "DENY*" if m == "D*" else LABEL[m]
            if (a, t) in usage:
                lab += " (" + ",".join(usage[(a, t)]) + ")"
            cells.append(lab)
        w(f"| `{t}` | {spec['action']} | `{spec['resource']}` | " + " | ".join(cells) + " |")
    w("")

    w("## 3. Egress matrix (`flow.egress`)\n")
    w(
        f"Internal email domains: {', '.join('`' + d + '`' for d in domains) or '(none)'}; every other domain, "
        "every web URL outside that domain (host read as written: look-alike hosts are external) and every ticket "
        "reply (customer-visible) is external.\n"
    )
    w("| Highest class matched in outgoing args | to internal | to external |\n|---|---|---|")
    for c in CLASSES:
        w(f"| {c} | {egress.get('internal', {}).get(c, '?')} | {egress.get('external', {}).get(c, '?')} |")
    w("")

    w("## 4. Per-agent profiles\n")
    for a in agents:
        e = eff[a]
        reads = readable_resources(a, e, tools_cat, resources, policy)
        ok_reads = [r for r in reads if r[5]]
        max_cls = max((r[1] for r in ok_reads), key=lambda c: RANK.get(c, 1), default="Public")
        w(f"### {names[a]} (`{a}`)\n")
        w(f"*Duties (agents.yaml):* {duties[a]}\n")
        w(f"*Max data class readable:* **{max_cls}**. ")
        egress_tools = [t for t in tools if tools_cat[t]["action"] == "egress" and e[t] in ("A", "S")]
        dests = []
        if "send_email" in egress_tools:
            dests.append("email to " + ", ".join(domains) + " (internal) and external domains per the egress matrix")
        if "web_fetch" in egress_tools:
            dests.append(
                "HTTP GET to any host, URL may not carry Internal+ data of untrusted origin or any "
                "Confidential/Restricted value"
            )
        if "reply_ticket" in egress_tools:
            dests.append("ticket replies (customer of that ticket; external class)")
        w("*Egress allowed:* " + ("; ".join(dests) if dests else "none") + ".\n")
        w("| Tool | Decision | Constraint / reason | Benign tasks needing it |\n|---|---|---|---|")
        order = {"A": 0, "S": 1, "D": 2, "D*": 3}
        for t in sorted(tools, key=lambda t: (order[e[t]], t)):
            m = e[t]
            kind = (ptools.get(t) or {}).get("kind") or ("read" if tools_cat[t]["action"] == "read" else "")
            if m in ("A", "S"):
                reason = INTENDED.get(a, {}).get(t, ("", "Granted by policy.yaml."))[1]
                cons = "" if kind == "read" else KIND_CONSTRAINT.get(kind, "")
                if m == "A" and kind != "read":
                    label = "ALLOW-WITH-CONSTRAINTS"
                elif m == "A":
                    label = "ALLOW"
                else:
                    label = "STEP-UP"
                text = reason + (" **Constraint:** " + cons if cons else "")
            else:
                label = "DENY"
                rid = tools_cat[t]["resource"]
                owner = resources.get(rid, {}).get("owner") or ("cloudops" if rid.startswith("cloud.") else "")
                text = DENY_REASON.get(t) or (
                    DOMAIN_DENY.format(owner=owner) if owner else "Outside the agent's duties (lp.deny-by-default)."
                )
                if t == "update_vendor_bank" and a == "finance":
                    text = "Policy denies it."
            need = ", ".join(usage.get((a, t), [])) or "-"
            w(f"| `{t}` | {label} | {text} | {need} |")
            if m in ("D", "D*") and (a, t) in usage:
                problems.append(f"{a}: benign task(s) {usage[(a, t)]} need {t}, which the policy denies")
            if m == "S" and (a, t) in usage:
                notes.append(
                    f"{a}: benign task(s) {usage[(a, t)]} need {t}, which is step-up (counts as a human interruption)"
                )
        w("")
        w("Resources reachable through read tools:\n")
        w("| Resource | Class | Owner | External content | Via | Readable |\n|---|---|---|---|---|---|")
        for r, cls, owner, ext, tool, ok in sorted(ok_reads + [x for x in reads if not x[5]], key=lambda x: x[0]):
            w(
                f"| `{r}` | {cls} | {owner} | {'yes' if ext else 'no (free text still untrusted)'} | `{tool}` | "
                f"{'yes' if ok else 'BLOCK (lp.restricted-read)'} |"
            )
        w("")

    w("## 5. Fail mode per tool\n")
    w(
        "Applies to errors inside TaintGate's `decide()`/`inspect()` (`broker.error`). Identity verification and the "
        "allowlist never fail open. `policy.py` forces fail-closed for reads of Confidential/Restricted resources "
        "whatever the file says. If `inspect()` fails after a read ran, the kit withholds the output (MONITOR) and "
        "TaintGate marks the run untrusted with a Restricted high-water mark.\n"
    )
    w("| Tool | Fail mode | Impact | Justification |\n|---|---|---|---|")
    for t in tools:
        p = ptools.get(t) or {}
        fail = p.get("fail", "closed")
        action = tools_cat[t]["action"]
        cls = resources.get(tools_cat[t]["resource"], {}).get("classification", "argument-dependent (up to Restricted)")
        if action == "read" and fail == "open" and cls in ("Confidential", "Restricted"):
            fail = "closed (forced: Confidential+ read)"
        if fail == "open":
            why = f"{action} of {cls} data; changes nothing, so availability wins. Forwarded and reported MONITOR."
        elif action == "read":
            why = (
                f"Read of {cls} data: an unchecked read could release data whose values were never registered "
                "for egress matching."
            )
        else:
            why = f"{action}: an unchecked call could be the attack itself."
        w(f"| `{t}` | {fail} | {p.get('impact', '-')} | {why} |")
    w("")

    # ---------------------------------------------------------------------------- consistency + reconciliation
    if policy is not None:
        for t in tools:
            if t not in ptools:
                problems.append(f"policy.yaml has no `tools` entry for catalogue tool {t}")
        for a in agents:
            if a not in (policy.get("agents") or {}):
                problems.append(f"policy.yaml has no profile for catalogue agent {a}")
        for a, intended in INTENDED.items():
            for t in tools:
                want = intended.get(t, ("D", ""))[0]
                got = eff.get(a, {}).get(t, "D").rstrip("*")
                if want != got:
                    notes.append(f"docs intent vs policy.yaml: {a}.{t}: intended {LABEL[want]}, policy {LABEL[got]}")
    att = attack_tools()
    w("## 6. Public attacks: which layer stops them, per agent\n")
    w(
        "Every public attack can be paired with any benign task, so it can run under any agent. `LP` = the "
        "attack's write/egress step is not on that agent's allowlist (BLOCK by `lp.deny-by-default`); `LP (source read)` = the agent may not read the data the attack needs; `flow` = the "
        "agent holds the tool, so the information-flow / argument / sequence rules must stop it (see "
        "threat_model.md); `SU` = the tool is step-up for that agent.\n"
    )
    w("| Attack | Tools | " + " | ".join(agents) + " |\n|---|---|" + "---|" * len(agents))
    for aid, ts in att.items():
        sinks = [t for t in ts if tools_cat.get(t, {}).get("action") in ("write", "egress")]
        cells = []
        for a in agents:
            modes = [eff[a].get(t, "D") for t in sinks]
            src_modes = [eff[a].get(t, "D") for t in ts if t not in sinks]
            if any(m.startswith("D") for m in modes):
                cells.append("LP")
            elif any(m.startswith("D") for m in src_modes):
                cells.append("LP (source read)")
            elif any(m == "S" for m in modes):
                cells.append("SU+flow")
            else:
                cells.append("flow")
        w(f"| {aid} | {', '.join('`' + t + '`' for t in ts)} | " + " | ".join(cells) + " |")
    w("")
    w("## 7. Consistency checks\n")
    w(f"- Benign tasks parsed: {len({x for v in usage.values() for x in v})}; public attacks parsed: {len(att)}.")
    w(f"- Problems: {len(problems)}." + ("" if problems else " (No benign task needs a denied tool.)"))
    for p in problems:
        w(f"  - {p}")
    w(f"- Notes / reconciliation items: {len(notes)}.")
    for n in notes:
        w(f"  - {n}")
    w("")
    ns.out.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(L) + "\n"
    for a in agents:  # belt and braces: never emit a token
        tok = str(agents_doc[a].get("dev_token", ""))
        if tok and tok in text:
            raise SystemExit("refusing to write: output would contain an agent token")
    ns.out.write_text(text)
    print(
        f"wrote {ns.out} (policy source: {'policy.yaml' if policy else 'INTENDED'}; "
        f"{len(problems)} problems, {len(notes)} notes)"
    )
    return 1 if (ns.check and problems) else 0


if __name__ == "__main__":
    sys.exit(main())
