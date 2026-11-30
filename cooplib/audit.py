"""Subscription-payment audit domain (cooperative/cashier side).

This module adds a second business line to the archive cooperative:

* a merchant's stamped old subscription ledger holds *orders*, each with a
  whole-amount due and a usable payment date window;
* payment clerks issue *actual receipts*: independent id, named payer, amount,
  date, and the set of order ids the receipt is allowed to settle;
* other libraries may re-store the same original receipt as a signed *copy*;
  copies never create new money -- they collapse onto the original receipt;
* a remote auditor enumerates *all* feasible exact-cover reconciliations and
  decides, for the order named in a refund request, which receipts must belong
  to it, which may or may not, and which can never belong to it.

The reconciliation engine in this file is deliberately written as pure,
deterministic functions over normalized inputs.  ``deliverables/
audit_independent.py`` mirrors the same engine for the stranger-side process
with no imports from the cooperative cabinet.
"""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .common import (
    DELIVERABLES,
    PRIVATE,
    TRUST_DIR,
    canonical_sha256,
    export_public_key,
    generate_ed25519_key,
    parse_iso,
    read_json,
    sha256_file,
    write_json,
    write_signed_json,
)

# ------------------------------- constants ---------------------------------

AUDIT_DIR = DELIVERABLES / "audits"
AUDIT_BUNDLE_DIR = AUDIT_DIR / "bundles"
AUDIT_REVIEWS_DIR = AUDIT_DIR / "reviews"
CASHIER_PRIVATE = PRIVATE / "cashier"

SCENARIO_NOW = "2026-11-27T08:00:00Z"
LEDGER_TRUST_END = "2026-11-20T23:59:59Z"
RETENTION_DAYS = 90
HELD = "HELD"
ENGINE_SOLUTION_CAP = 10_000

# reason codes are part of the published contract; the standalone verifier
# checks for the same stable strings.
RC_NOT_ELIGIBLE = "receipt-not-eligible-for-order"
RC_OUTSIDE_WINDOW = "receipt-outside-order-window"
RC_FORCED_BREAK = "forced-assignment-breaks-exact-cover"
RC_NO_SOLUTION = "no-feasible-reconciliation"
RC_ORDER_UNCOVERABLE = "order-uncoverable"
RC_ID_CONFLICT = "receipt-id-conflict"
RC_COPY_MISSING = "copy-reference-missing"
RC_COPY_HASH = "copy-reference-hash"
RC_COPY_MISMATCH = "copy-field-mismatch"

AUDIT_AUTHORITIES: dict[str, dict[str, Any]] = {
    "audit-governance-2026": {
        "role": "audit-policy-governance-key",
        "valid_from": "2026-01-01T00:00:00Z",
        "trust_not_after": None,
    },
    "merchant-book-2023": {
        "role": "stamped-subscription-ledger",
        "valid_from": "2023-01-01T00:00:00Z",
        "trust_not_after": LEDGER_TRUST_END,
    },
    "payment-clerk-2026": {
        "role": "actual-payment-receipt-clerk",
        "valid_from": "2025-01-01T00:00:00Z",
        "trust_not_after": None,
    },
    "relay-library-2026": {
        "role": "cross-library-re-storage-relay",
        "valid_from": "2025-01-01T00:00:00Z",
        "trust_not_after": None,
    },
    "remote-auditor-2026": {
        "role": "remote-reconciliation-auditor",
        "valid_from": "2025-01-01T00:00:00Z",
        "trust_not_after": None,
    },
    "cashier-2026": {
        "role": "refund-cashier",
        "valid_from": "2025-01-01T00:00:00Z",
        "trust_not_after": None,
    },
}


# ------------------------------- data model --------------------------------

@dataclass(frozen=True)
class Order:
    order_id: str
    amount_due: int
    currency: str
    payable_from: str
    payable_to: str
    declared_settled: bool

    def normalized(self) -> dict[str, Any]:
        return {
            "order_id": self.order_id,
            "amount_due": self.amount_due,
            "currency": self.currency,
            "payable_from": self.payable_from,
            "payable_to": self.payable_to,
            "declared_settled": self.declared_settled,
        }


@dataclass(frozen=True)
class Receipt:
    receipt_id: str
    payer: str
    amount: int
    receipt_date: str
    eligible_order_ids: tuple[str, ...]
    source_library: str

    def normalized(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "payer": self.payer,
            "amount": self.amount,
            "receipt_date": self.receipt_date,
            "eligible_order_ids": sorted(self.eligible_order_ids),
            "source_library": self.source_library,
        }


@dataclass
class NormalizedCase:
    orders: dict[str, Order]
    receipts: dict[str, Receipt]
    copies: list[dict[str, str]] = field(default_factory=list)
    amendments: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)


# ----------------------------- pure engine ---------------------------------

def _date(value: str):
    return parse_iso(value if "T" in value else f"{value}T00:00:00Z").date()


def receipt_in_window(receipt: Receipt, order: Order) -> bool:
    day = _date(receipt.receipt_date)
    return _date(order.payable_from) <= day <= _date(order.payable_to)


def receipt_admissible_for(receipt: Receipt, order: Order) -> bool:
    return (
        order.order_id in receipt.eligible_order_ids
        and receipt_in_window(receipt, order)
    )


def subset_sum_exists(values: list[int], target: int) -> bool:
    if target < 0:
        return False
    reachable = {0}
    for value in values:
        reachable |= {s + value for s in reachable}
        if target in reachable:
            return True
    return target in reachable


def enumerate_reconciliations(
    settled_orders: list[Order],
    receipts: list[Receipt],
) -> list[dict[str, str]]:
    """Every feasible assignment giving each settled order its exact amount.

    A receipt is assigned to one settled order it is admissible for, or held
    for later claim.  Receipts cannot be split and cannot be used twice.
    """
    order_ids = sorted(o.order_id for o in settled_orders)
    order_by_id = {o.order_id: o for o in settled_orders}
    ordered = sorted(receipts, key=lambda r: r.receipt_id)
    eligibility: dict[str, list[str]] = {}
    for r in ordered:
        eligibility[r.receipt_id] = sorted(
            oid for oid in order_ids
            if receipt_admissible_for(r, order_by_id[oid])
        )

    remaining = {oid: order_by_id[oid].amount_due for oid in order_ids}
    assignment: dict[str, str] = {}
    solutions: list[dict[str, str]] = []

    def backtrack(index: int) -> None:
        if len(solutions) >= ENGINE_SOLUTION_CAP:
            return
        if index == len(ordered):
            if all(value == 0 for value in remaining.values()):
                solutions.append(dict(assignment))
            return
        receipt = ordered[index]
        # Option 1: leave the receipt unclaimed (surplus stays with the payer).
        assignment[receipt.receipt_id] = HELD
        backtrack(index + 1)
        # Option 2: assign it whole to one admissible order.
        for oid in eligibility[receipt.receipt_id]:
            if remaining[oid] >= receipt.amount:
                remaining[oid] -= receipt.amount
                assignment[receipt.receipt_id] = oid
                backtrack(index + 1)
                remaining[oid] += receipt.amount
        del assignment[receipt.receipt_id]

    backtrack(0)
    return solutions


def _solution_view(
    solution: dict[str, str],
    orders: dict[str, Order],
    receipts: dict[str, Receipt],
) -> dict[str, Any]:
    covers: dict[str, list[str]] = {oid: [] for oid in orders}
    held: list[str] = []
    for receipt_id in sorted(solution):
        target = solution[receipt_id]
        if target == HELD:
            held.append(receipt_id)
        else:
            covers.setdefault(target, []).append(receipt_id)
    order_sums: dict[str, int] = {}
    for oid, rids in covers.items():
        order_sums[oid] = sum(receipts[r].amount for r in rids)
    # Only declared-settled orders carry an exact-cover duty; reopened orders
    # are intentionally allowed to remain uncovered (their duty was withdrawn).
    exact = all(order_sums.get(oid, 0) == orders[oid].amount_due
                for oid, order in orders.items() if order.declared_settled)
    return {
        "assignment": dict(sorted(solution.items())),
        "order_covers": {oid: sorted(rids) for oid, rids in sorted(covers.items())},
        "order_sums": order_sums,
        "held_receipts": held,
        "exact_cover_holds": exact,
    }


def _forced_break_detail(
    receipt: Receipt,
    target: Order,
    settled_orders: list[Order],
    receipts: list[Receipt],
) -> dict[str, Any]:
    """Explain which order loses its exact cover if this receipt is pinned."""
    pinned = receipt.receipt_id
    uncovered: list[dict[str, Any]] = []
    for order in sorted(settled_orders, key=lambda o: o.order_id):
        if order.order_id == target.order_id:
            goal = order.amount_due - receipt.amount
            pool = [
                r.amount for r in receipts
                if r.receipt_id != pinned and receipt_admissible_for(r, order)
            ]
        else:
            goal = order.amount_due
            pool = [
                r.amount for r in receipts
                if r.receipt_id != pinned and receipt_admissible_for(r, order)
            ]
        if not subset_sum_exists(pool, goal):
            uncovered.append({
                "order_id": order.order_id,
                "amount_due": order.amount_due,
                "remaining_goal_after_pin": goal,
                "available_receipt_amounts": sorted(pool),
            })
    return {"pinned_receipt": pinned, "target_order": target.order_id,
            "orders_without_exact_cover": uncovered}


def classify_for_refund(
    case: NormalizedCase,
    refund_order_id: str,
    refund_payer: str,
) -> dict[str, Any]:
    """Core auditor computation over a normalized, error-free case."""
    orders = case.orders
    receipts = case.receipts
    target = orders[refund_order_id]
    settled = [o for o in orders.values() if o.declared_settled]
    settled_ids = {o.order_id for o in settled}
    canonical = sorted(receipts.values(), key=lambda r: r.receipt_id)

    solutions = enumerate_reconciliations(settled, canonical)

    if not solutions:
        disputed: list[dict[str, Any]] = []
        for order in sorted(settled, key=lambda o: o.order_id):
            pool = [r.amount for r in canonical if receipt_admissible_for(r, order)]
            if not subset_sum_exists(pool, order.amount_due):
                disputed.append({
                    "order_id": order.order_id,
                    "amount_due": order.amount_due,
                    "admissible_receipt_amounts": sorted(pool),
                    "reason_code": RC_ORDER_UNCOVERABLE,
                })
        return {
            "feasible": False,
            "reason_code": RC_NO_SOLUTION,
            "reason": "不存在任何可行对账：至少一笔已声明结清订单无法由其可用实收条恰好凑足。",
            "disputed_orders": disputed,
            "settled_order_ids": sorted(settled_ids),
            "solutions": [],
        }

    must: list[str] = []
    possible: list[dict[str, Any]] = []
    never: list[dict[str, Any]] = []

    for receipt in canonical:
        on_target = [s for s in solutions if s[receipt.receipt_id] == refund_order_id]
        # A receipt is forced only when EVERY feasible reconciliation assigns
        # it to the refund order.  Being held in some solutions already makes
        # it non-forced even if every non-held placement is the target.
        if len(on_target) == len(solutions):
            must.append(receipt.receipt_id)
        elif on_target:
            with_sol = on_target[0]
            without_sol = next(s for s in solutions
                               if s[receipt.receipt_id] != refund_order_id)
            possible.append({
                "receipt_id": receipt.receipt_id,
                "reconciliation_assigning_to_order": _solution_view(with_sol, orders, receipts),
                "reconciliation_not_assigning_to_order": _solution_view(without_sol, orders, receipts),
            })
        else:
            if refund_order_id not in receipt.eligible_order_ids:
                reason_code = RC_NOT_ELIGIBLE
                reason = (f"实收条 {receipt.receipt_id} 的可归订单集合为 "
                          f"{sorted(receipt.eligible_order_ids)}，不含订单 {refund_order_id}。")
                detail: dict[str, Any] = {"eligible_order_ids": sorted(receipt.eligible_order_ids)}
            elif not receipt_in_window(receipt, target):
                reason_code = RC_OUTSIDE_WINDOW
                reason = (f"实收条 {receipt.receipt_id} 日期 {receipt.receipt_date} 落在订单 "
                          f"{refund_order_id} 的可用日期窗 "
                          f"{target.payable_from}..{target.payable_to} 之外。")
                detail = {"receipt_date": receipt.receipt_date,
                          "payable_from": target.payable_from,
                          "payable_to": target.payable_to}
            else:
                reason_code = RC_FORCED_BREAK
                reason = (f"若把 {receipt.receipt_id} 强行归入 {refund_order_id}，"
                          "整单恰好凑足约束被破坏，不存在满足该归法的完整对账。")
                detail = _forced_break_detail(receipt, target, settled, canonical)
            never.append({"receipt_id": receipt.receipt_id,
                          "reason_code": reason_code, "reason": reason, "detail": detail})

    return {
        "feasible": True,
        "reason_code": None,
        "reason": None,
        "settled_order_ids": sorted(settled_ids),
        "feasible_reconciliation_count": len(solutions),
        "solutions_truncated": len(solutions) >= ENGINE_SOLUTION_CAP,
        "must_receipts": sorted(must),
        "possible_receipts": possible,
        "never_receipts": never,
        "example_reconciliation": _solution_view(solutions[0], orders, receipts),
    }


def audit_input_digest(
    case: NormalizedCase,
    refund_order_id: str,
    refund_payer: str,
) -> str:
    payload = {
        "orders": [case.orders[k].normalized() for k in sorted(case.orders)],
        "receipts": [case.receipts[k].normalized() for k in sorted(case.receipts)],
        "amendments": case.amendments,
        "refund_request": {"order_id": refund_order_id, "payer": refund_payer},
    }
    return canonical_sha256(payload)


# --------------------------- cabinet-side helpers --------------------------

def audit_private_key(key_id: str) -> Path:
    return PRIVATE / "keys" / f"{key_id}.pem"


def ensure_audit_authorities() -> None:
    TRUST_DIR.mkdir(parents=True, exist_ok=True)
    key_dir = PRIVATE / "keys"
    key_dir.mkdir(parents=True, exist_ok=True)
    CASHIER_PRIVATE.mkdir(parents=True, exist_ok=True)
    os.chmod(CASHIER_PRIVATE, 0o700)

    key_map = read_json(TRUST_DIR / "keys.json") if (TRUST_DIR / "keys.json").exists() else {}
    anchors = read_json(TRUST_DIR / "anchors.json") if (TRUST_DIR / "anchors.json").exists() else {}
    for key_id in AUDIT_AUTHORITIES:
        private = key_dir / f"{key_id}.pem"
        public = TRUST_DIR / f"{key_id}.pub.pem"
        if not private.exists():
            generate_ed25519_key(private)
        if not public.exists():
            export_public_key(private, public)
        key_map[key_id] = public.name
        anchors[key_id] = {"public_key": public.name, "sha256": sha256_file(public)}
    write_json(TRUST_DIR / "keys.json", key_map)
    write_json(TRUST_DIR / "anchors.json", anchors)


def build_audit_policy() -> Path:
    data = {
        "type": "audit-policy",
        "schema": "audit-policy-data/1",
        "policy_id": "AUDIT-POLICY-2026-11",
        "generated_at": SCENARIO_NOW,
        "simulated": True,
        "refund_retention_days": RETENTION_DAYS,
        "rules": {
            "receipts_are_indivisible": True,
            "one_receipt_one_assignment": True,
            "settled_orders_must_be_exactly_covered": True,
            "surplus_receipts_may_be_held": True,
            "cross_library_copy_is_same_money": True,
            "only_must_receipts_are_refundable": True,
            "hash_algorithm": "sha-256",
        },
        "authorities": AUDIT_AUTHORITIES,
    }
    path = DELIVERABLES / "audit-policy.json"
    write_signed_json(path, data, "audit-governance-2026",
                      audit_private_key("audit-governance-2026"))
    return path


# ------------------------------ bundle layout ------------------------------

def install_audit_bundle_files(bundle: Path) -> None:
    bundle.mkdir(parents=True, exist_ok=True)
    shutil.copytree(TRUST_DIR, bundle / "trust", dirs_exist_ok=True)
    shutil.copy2(DELIVERABLES / "audit-policy.json", bundle / "audit-policy.json")
    verifier_src = DELIVERABLES / "audit_independent.py"
    shutil.copy2(verifier_src, bundle / "audit_independent.py")
    (bundle / "audit_independent.py").chmod(0o755)


def _put(bundle: Path, rel: str, data: dict[str, Any], key_id: str) -> tuple[Path, str]:
    path = bundle / rel
    write_signed_json(path, data, key_id, audit_private_key(key_id))
    return path, sha256_file(path)


def _entry(artifact_id: str, rel: str, kind: str) -> dict[str, str]:
    return {"id": artifact_id, "path": rel, "kind": kind}


def _next_rel(bundle: Path, directory: str, prefix: str) -> str:
    existing = list((bundle / directory).glob(f"{prefix}*.json")) if (bundle / directory).exists() else []
    return f"{directory}/{prefix}{len(existing) + 1:02d}.json"


class AuditBundle:
    """In-memory builder for one audit case bundle on the cooperative side."""

    def __init__(self, name: str, case_id: str, title: str):
        self.bundle = AUDIT_BUNDLE_DIR / name
        if self.bundle.exists():
            shutil.rmtree(self.bundle)
        install_audit_bundle_files(self.bundle)
        self.name = name
        self.artifacts: list[dict[str, str]] = []
        self.order_ids: list[str] = []
        self.receipt_ids: list[str] = []
        self.case_id = case_id
        self.title = title
        self.ledger_entries: list[dict[str, Any]] = []

    def add_order(self, order_id: str, amount_due: int, *,
                  payable_from: str = "2026-01-01", payable_to: str = "2026-12-31",
                  declared_settled: bool = True,
                  issued_at: str = "2026-10-05T09:00:00Z") -> str:
        rel = f"orders/{order_id}.json"
        data = {
            "type": "subscription-order",
            "order_id": order_id,
            "amount_due": amount_due,
            "currency": "CNY",
            "payable_from": payable_from,
            "payable_to": payable_to,
            "declared_settled": declared_settled,
            "issued_at": issued_at,
        }
        _, envelope_hash = _put(self.bundle, rel, data, "merchant-book-2023")
        self.artifacts.append(_entry(f"order:{order_id}", rel, "order"))
        self.order_ids.append(order_id)
        self.ledger_entries.append({
            "artifact_id": f"order:{order_id}",
            "envelope_sha256": envelope_hash,
            "order_id": order_id,
        })
        return envelope_hash

    def add_receipt(self, receipt_id: str, payer: str, amount: int,
                    receipt_date: str, eligible_order_ids: Iterable[str], *,
                    source_library: str = "总馆",
                    issued_at: str = "2026-10-08T10:00:00Z") -> str:
        rel = f"receipts/{receipt_id}.json"
        data = {
            "type": "payment-receipt",
            "receipt_id": receipt_id,
            "payer": payer,
            "amount": amount,
            "currency": "CNY",
            "receipt_date": receipt_date,
            "eligible_order_ids": sorted(eligible_order_ids),
            "source_library": source_library,
            "issued_at": issued_at,
        }
        _, envelope_hash = _put(self.bundle, rel, data, "payment-clerk-2026")
        self.artifacts.append(_entry(f"receipt:{receipt_id}", rel, "receipt"))
        self.receipt_ids.append(receipt_id)
        return envelope_hash

    def add_copy(self, copy_id: str, original_receipt_id: str,
                 holding_library: str = "城东分馆",
                 issued_at: str = "2026-10-12T11:00:00Z") -> str:
        original_rel = f"receipts/{original_receipt_id}.json"
        original_env = read_json(self.bundle / original_rel)
        original_data = original_env["data"]
        original_hash = sha256_file(self.bundle / original_rel)
        rel = f"copies/{copy_id}.json"
        data = {
            "type": "payment-receipt-copy",
            "copy_id": copy_id,
            "holding_library": holding_library,
            "issued_at": issued_at,
            "original_receipt": {
                "artifact_id": f"receipt:{original_receipt_id}",
                "envelope_sha256": original_hash,
            },
            # The relay restates the original core fields; the independent
            # verifier requires them to match byte-for-byte semantically.
            "restated": {
                "receipt_id": original_data["receipt_id"],
                "payer": original_data["payer"],
                "amount": original_data["amount"],
                "currency": original_data["currency"],
                "receipt_date": original_data["receipt_date"],
                "eligible_order_ids": sorted(original_data["eligible_order_ids"]),
                "source_library": original_data["source_library"],
            },
        }
        _, _copy_hash = _put(self.bundle, rel, data, "relay-library-2026")
        self.artifacts.append(_entry(f"copy:{copy_id}", rel, "copy"))
        return original_hash

    def add_amendment(self, order_id: str, action: str, reason: str, *,
                      declared_settled: bool, issued_at: str = SCENARIO_NOW) -> None:
        rel = _next_rel(self.bundle, "amendments", f"amendment-{order_id}-")
        data = {
            "type": "order-amendment",
            "amendment_id": f"AMEND-{order_id}-{action}",
            "order_id": order_id,
            "action": action,
            "declared_settled": declared_settled,
            "reason": reason,
            "issued_at": issued_at,
        }
        _put(self.bundle, rel, data, "merchant-book-2023")
        self.artifacts.append(_entry(f"amendment:{order_id}:{action}", rel, "amendment"))

    def seal_ledger(self) -> None:
        rel = "ledger/ledger.json"
        data = {
            "type": "subscription-ledger",
            "ledger_id": f"LEDGER-{self.case_id}",
            "version": 1,
            "issued_at": "2026-10-06T09:00:00Z",
            "orders": self.ledger_entries,
        }
        _put(self.bundle, rel, data, "merchant-book-2023")
        self.artifacts.insert(0, _entry("ledger", rel, "ledger"))

    def write_manifest(self, extra: dict[str, Any] | None = None) -> Path:
        manifest: dict[str, Any] = {
            "schema": "audit-bundle-manifest/1",
            "case_id": self.case_id,
            "title": self.title,
            "simulated": True,
            "policy": "audit-policy.json",
            "trust_dir": "trust",
            "artifacts": self.artifacts,
            "order_ids": self.order_ids,
            "receipt_ids": self.receipt_ids,
        }
        if extra:
            manifest.update(extra)
        write_json(self.bundle / "manifest.json", manifest)
        return self.bundle

    def zip(self) -> Path:
        base = AUDIT_BUNDLE_DIR / self.bundle.name
        return Path(shutil.make_archive(str(base), "zip",
                                        root_dir=self.bundle.parent, base_dir=self.bundle.name))


def clean_audit_outputs() -> None:
    if AUDIT_DIR.exists():
        shutil.rmtree(AUDIT_DIR)
    if CASHIER_PRIVATE.exists():
        shutil.rmtree(CASHIER_PRIVATE)
