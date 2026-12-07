"""TaintGate SOC dashboard: a separate, read-only, stdlib-only web app that tails the audit log.

    python -m taintgate.dashboard.server --log audit/audit.jsonl --port 8500
    python -m taintgate.dashboard.sample --out /tmp/audit_demo.jsonl

It never sits in the broker's hot path: it only reads the JSON Lines audit log (see docs/audit-contract.md).
"""
