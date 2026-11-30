"""Cashier-side refund handling for subscription-payment audits.

The cashier never recomputes which receipts must fund a refund order; that
decision arrives in the remote auditor's signed conclusion.  The cashier
controls the private refund retention period, the running refund records
(including records imported from another counter), and each receipt's
remaining refundable balance.

A refund for a named payer is allowed only when *all* of the following hold:

1. the auditor's current conclusion marks the receipt as a must-receipt of the
   named original order;
2. the receipt names that exact payer;
3. the receipt date is still inside the cashier's retention window;
4. the receipt has remaining refundable balance after every recorded refund.
"""
from __future__ import annotations

import json
import os
from datetime import timedelta
from pathlib import Path
from typing import Any

from .audit import CASHIER_PRIVATE, RETENTION_DAYS, SCENARIO_NOW, audit_private_key
from .common import make_envelope, parse_iso, read_json, write_json

CASHIER_KEY = "cashier-2026"
REFUND_LOG = CASHIER_PRIVATE / "refund-records.jsonl"
RETENTION_FILE = CASHIER_PRIVATE / "retention.json"


# ----------------------------- retention setup -----------------------------

def ensure_cashier_state() -> None:
    CASHIER_PRIVATE.mkdir(parents=True, exist_ok=True)
    os.chmod(CASHIER_PRIVATE, 0o700)
    if not RETENTION_FILE.exists():
        write_json(RETENTION_FILE, {
            "type": "cashier-retention-policy",
            "issued_at": SCENARIO_NOW,
            "retention_days": RETENTION_DAYS,
            "description": "实收条自收款日起可办理退款的保留期；过期仅可查不可退。",
        }, mode=0o600)
    if not REFUND_LOG.exists():
        REFUND_LOG.touch(mode=0o600)


def load_retention() -> dict[str, Any]:
    ensure_cashier_state()
    return read_json(RETENTION_FILE)


def within_retention(receipt_date: str, *, now: str = SCENARIO_NOW,
                     retention_days: int | None = None) -> tuple[bool, str]:
    if retention_days is None:
        retention_days = load_retention()["retention_days"]
    day = parse_iso(receipt_date if "T" in receipt_date
                    else f"{receipt_date}T00:00:00Z")
    deadline = day + timedelta(days=retention_days)
    current = parse_iso(now)
    if current <= deadline:
        return True, deadline.isoformat().replace("+00:00", "Z")
    return False, deadline.isoformat().replace("+00:00", "Z")


# ------------------------------ refund records -----------------------------

def make_refund_envelope(receipt_id: str, order_id: str, payer: str, amount: int, *,
                         source: str = "本柜", now: str = SCENARIO_NOW,
                         note: str = "") -> dict[str, Any]:
    """Sign a refund record envelope without touching any running log.

    Use this to fabricate another counter's separately exported log; the local
    cashier's own running log is only extended by :func:`record_refund`.
    """
    ensure_cashier_state()
    data = {
        "type": "refund-record",
        "receipt_id": receipt_id,
        "order_id": order_id,
        "payer": payer,
        "amount": amount,
        "currency": "CNY",
        "source_counter": source,
        "note": note,
        "issued_at": now,
    }
    return make_envelope(data, CASHIER_KEY, audit_private_key(CASHIER_KEY))


def record_refund(receipt_id: str, order_id: str, payer: str, amount: int, *,
                  source: str = "本柜", now: str = SCENARIO_NOW,
                  note: str = "") -> dict[str, Any]:
    """Append a cashier-signed refund record to this cashier's private log."""
    ensure_cashier_state()
    envelope = make_refund_envelope(receipt_id, order_id, payer, amount,
                                    source=source, now=now, note=note)
    with REFUND_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(envelope, ensure_ascii=False) + "\n")
    return envelope


def load_refund_log(paths: list[Path] | None = None) -> list[dict[str, Any]]:
    """Read the given signed refund logs.

    Pass ``[REFUND_LOG]`` explicitly for this cashier's own running log;
    externally supplied logs (another counter's export) are read separately so
    a single external record is never counted twice.
    """
    paths = [] if paths is None else paths
    records: list[dict[str, Any]] = []
    for path in paths:
        if not path or not Path(path).is_file():
            continue
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def refunded_total(receipt_id: str, *,
                   extra_logs: list[Path] | None = None) -> int:
    # This cashier's own running log always counts, plus every separately
    # supplied (e.g. another counter's) signed log.
    paths = [REFUND_LOG, *(extra_logs or [])]
    total = 0
    for envelope in load_refund_log(paths):
        data = envelope.get("data", {})
        if data.get("type") == "refund-record" and data.get("receipt_id") == receipt_id:
            total += int(data["amount"])
    return total


# ----------------------------- published export ----------------------------

def export_refund_log(destination: Path) -> Path:
    """Publish the signed running log for another counter / external review."""
    ensure_cashier_state()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(REFUND_LOG.read_text(encoding="utf-8"), encoding="utf-8")
    os.chmod(destination, 0o644)
    return destination


def write_signed_refund_export(destination: Path, records: list[dict[str, Any]]) -> Path:
    """Package externally supplied refund records (e.g. another counter's)."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(env, ensure_ascii=False) for env in records]
    destination.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    os.chmod(destination, 0o644)
    return destination


# --------------------------- eligibility decision --------------------------

def evaluate_refund(
    receipt_id: str,
    order_id: str,
    payer: str,
    requested_amount: int,
    conclusion: dict[str, Any],
    receipt_lookup: dict[str, dict[str, Any]],
    *,
    now: str = SCENARIO_NOW,
    extra_refund_logs: list[Path] | None = None,
) -> dict[str, Any]:
    """Apply every cashier gate; return a machine-readable decision."""
    checks: list[dict[str, Any]] = []

    def gate(gate_id: str, ok: bool, message: str, **extra: Any) -> bool:
        checks.append({"id": gate_id, "pass": ok, "message": message, **extra})
        return ok

    # ``conclusion`` is a signed envelope; the decision payload is under data.
    payload = conclusion.get("data", conclusion)
    result = payload.get("result", {})
    must = result.get("must_receipts", [])
    if not gate("gate-must-receipt", receipt_id in must,
                f"审计结论的必属实收条={must}；{receipt_id} 不在其中则不得退款。",
                must_receipts=must):
        allowed = False
    else:
        allowed = True

    receipt = receipt_lookup.get(receipt_id)
    if receipt is None:
        gate("gate-receipt-known", False, f"找不到实收条 {receipt_id}。")
        allowed = False
    else:
        gate("gate-receipt-known", True, f"实收条 {receipt_id} 存在。")
        allowed &= gate("gate-payer", receipt.get("payer") == payer,
                        f"条上付款人={receipt.get('payer')!r}，申请人={payer!r}。")
        in_window, deadline = within_retention(receipt["receipt_date"], now=now)
        allowed &= gate("gate-retention", in_window,
                        f"收款日 {receipt['receipt_date']} 的保留期截止 {deadline}；"
                        + ("仍在期内。" if in_window else "已过保留期，仅可查不可退。"),
                        retention_deadline=deadline)
        already = refunded_total(receipt_id, extra_logs=extra_refund_logs)
        remaining = int(receipt["amount"]) - already
        allowed &= gate("gate-balance", requested_amount <= remaining,
                        f"面额 {receipt['amount']}，累计已退 {already}，可退余额 {remaining}，"
                        f"本次申请 {requested_amount}。",
                        face_amount=receipt["amount"], already_refunded=already,
                        remaining=remaining)
        allowed &= gate("gate-amount-positive", requested_amount > 0,
                        "退款金额必须为正。")

    decision = {
        "allowed": bool(allowed),
        "receipt_id": receipt_id,
        "order_id": order_id,
        "payer": payer,
        "requested_amount": requested_amount,
        "decided_at": now,
        "conclusion_id": payload.get("conclusion_id"),
        "conclusion_input_digest": result.get("input_digest"),
        "checks": checks,
    }
    if allowed:
        decision["message"] = "准予退款：必属原单、付款人相符、在保留期内且余额充足。"
    else:
        failed = [c["id"] for c in checks if not c["pass"]]
        decision["message"] = "拒绝退款，未通过闸门：" + ", ".join(failed)
    return decision


# ------------------------------ balance query ------------------------------

def receipt_balances(
    receipt_lookup: dict[str, dict[str, Any]],
    *,
    now: str = SCENARIO_NOW,
    extra_refund_logs: list[Path] | None = None,
) -> list[dict[str, Any]]:
    """Answer: which remaining balance did each named payer actually receive."""
    rows: list[dict[str, Any]] = []
    for receipt_id in sorted(receipt_lookup):
        receipt = receipt_lookup[receipt_id]
        already = refunded_total(receipt_id, extra_logs=extra_refund_logs)
        in_window, deadline = within_retention(receipt["receipt_date"], now=now)
        rows.append({
            "receipt_id": receipt_id,
            "payer": receipt["payer"],
            "face_amount": receipt["amount"],
            "refunded_total": already,
            "remaining_refundable_balance": receipt["amount"] - already,
            "in_retention_window": in_window,
            "retention_deadline": deadline,
            "eligible_order_ids": receipt.get("eligible_order_ids", []),
            "receipt_date": receipt["receipt_date"],
        })
    return rows
