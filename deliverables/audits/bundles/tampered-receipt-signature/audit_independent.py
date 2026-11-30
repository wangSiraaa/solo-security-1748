#!/usr/bin/env python3
"""Independent verifier for subscription-payment audit bundles.

Self-contained like ``verify_independent.py``: Python standard library plus
the system OpenSSL executable only.  It never imports the cooperative cabinet
and never reads a hard-coded /workspace path.

Subcommands:

    audit   BUNDLE [--order OID --payer NAME] [--conclusion FILE] [--json]
            Re-verify every source envelope, normalize cross-library copies,
            enumerate every feasible exact-cover reconciliation, and check
            any published auditor conclusion against an independent recompute.

    refund  BUNDLE [--conclusion FILE] [--request FILE]
            [--refund-log FILE ...] [--now ISO] [--json]
            Apply the cashier gates (must-receipt, payer, retention window,
            remaining balance) to a refund request.

Exit status: 0 verified/allowed, 2 claim rejected or dispute, 3 usage error.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

HELD = "HELD"
ENGINE_SOLUTION_CAP = 10_000

RC_NOT_ELIGIBLE = "receipt-not-eligible-for-order"
RC_OUTSIDE_WINDOW = "receipt-outside-order-window"
RC_FORCED_BREAK = "forced-assignment-breaks-exact-cover"
RC_NO_SOLUTION = "no-feasible-reconciliation"
RC_ORDER_UNCOVERABLE = "order-uncoverable"
RC_ID_CONFLICT = "receipt-id-conflict"
RC_COPY_MISSING = "copy-reference-missing"
RC_COPY_HASH = "copy-reference-hash"
RC_COPY_MISMATCH = "copy-field-mismatch"


# ------------------------------ small utilities ----------------------------

def parse_iso(value: Any):
    if not isinstance(value, str) or not value:
        return None
    try:
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def verify_ed25519(data: Any, signature_b64: str, pub_path: Path) -> tuple[bool, str]:
    if not pub_path.is_file():
        return False, f"public key file is missing: {pub_path}"
    try:
        sig = base64.b64decode(signature_b64, validate=True)
    except Exception as exc:  # noqa: BLE001
        return False, f"signature is not valid base64: {exc}"
    with tempfile.TemporaryDirectory(prefix="audit-verify-") as td:
        root = Path(td)
        in_file = root / "canonical.json"
        sig_file = root / "signature.bin"
        in_file.write_bytes(canonical_bytes(data))
        sig_file.write_bytes(sig)
        proc = subprocess.run(
            [shutil.which("openssl") or "openssl", "pkeyutl", "-verify",
             "-pubin", "-inkey", str(pub_path), "-rawin",
             "-in", str(in_file), "-sigfile", str(sig_file)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc.returncode == 0:
            return True, "valid Ed25519 signature"
        detail = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip()
        return False, detail or "OpenSSL rejected signature"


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
        return {"order_id": self.order_id, "amount_due": self.amount_due,
                "currency": self.currency, "payable_from": self.payable_from,
                "payable_to": self.payable_to, "declared_settled": self.declared_settled}


@dataclass(frozen=True)
class Receipt:
    receipt_id: str
    payer: str
    amount: int
    receipt_date: str
    eligible_order_ids: tuple[str, ...]
    source_library: str

    def normalized(self) -> dict[str, Any]:
        return {"receipt_id": self.receipt_id, "payer": self.payer,
                "amount": self.amount, "receipt_date": self.receipt_date,
                "eligible_order_ids": sorted(self.eligible_order_ids),
                "source_library": self.source_library}


@dataclass
class NormalizedCase:
    orders: dict[str, Order]
    receipts: dict[str, Receipt]
    copies: list[dict[str, str]] = field(default_factory=list)
    amendments: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)


def _date(value: str):
    return parse_iso(value if "T" in value else f"{value}T00:00:00Z").date()


def receipt_in_window(receipt: Receipt, order: Order) -> bool:
    day = _date(receipt.receipt_date)
    return _date(order.payable_from) <= day <= _date(order.payable_to)


def receipt_admissible_for(receipt: Receipt, order: Order) -> bool:
    return order.order_id in receipt.eligible_order_ids and receipt_in_window(receipt, order)


# --------------------------- reconciliation engine -------------------------

def subset_sum_exists(values: list[int], target: int) -> bool:
    if target < 0:
        return False
    reachable = {0}
    for value in values:
        reachable |= {s + value for s in reachable}
        if target in reachable:
            return True
    return target in reachable


def enumerate_reconciliations(settled_orders: list[Order],
                              receipts: list[Receipt]) -> list[dict[str, str]]:
    order_ids = sorted(o.order_id for o in settled_orders)
    order_by_id = {o.order_id: o for o in settled_orders}
    ordered = sorted(receipts, key=lambda r: r.receipt_id)
    eligibility = {
        r.receipt_id: sorted(oid for oid in order_ids
                             if receipt_admissible_for(r, order_by_id[oid]))
        for r in ordered
    }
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
        assignment[receipt.receipt_id] = HELD
        backtrack(index + 1)
        for oid in eligibility[receipt.receipt_id]:
            if remaining[oid] >= receipt.amount:
                remaining[oid] -= receipt.amount
                assignment[receipt.receipt_id] = oid
                backtrack(index + 1)
                remaining[oid] += receipt.amount
        del assignment[receipt.receipt_id]

    backtrack(0)
    return solutions


def _solution_view(solution: dict[str, str], orders: dict[str, Order],
                   receipts: dict[str, Receipt]) -> dict[str, Any]:
    covers: dict[str, list[str]] = {oid: [] for oid in orders}
    held: list[str] = []
    for receipt_id in sorted(solution):
        target = solution[receipt_id]
        if target == HELD:
            held.append(receipt_id)
        else:
            covers.setdefault(target, []).append(receipt_id)
    order_sums = {oid: sum(receipts[r].amount for r in rids)
                  for oid, rids in covers.items()}
    # Only declared-settled orders carry an exact-cover duty; reopened orders
    # are intentionally allowed to remain uncovered (duty withdrawn).
    exact = all(order_sums.get(oid, 0) == orders[oid].amount_due
                for oid, order in orders.items() if order.declared_settled)
    return {
        "assignment": dict(sorted(solution.items())),
        "order_covers": {oid: sorted(rids) for oid, rids in sorted(covers.items())},
        "order_sums": order_sums,
        "held_receipts": held,
        "exact_cover_holds": exact,
    }


def _forced_break_detail(receipt: Receipt, target: Order,
                         settled_orders: list[Order],
                         receipts: list[Receipt]) -> dict[str, Any]:
    uncovered = []
    for order in sorted(settled_orders, key=lambda o: o.order_id):
        if order.order_id == target.order_id:
            goal = order.amount_due - receipt.amount
        else:
            goal = order.amount_due
        pool = [r.amount for r in receipts
                if r.receipt_id != receipt.receipt_id and receipt_admissible_for(r, order)]
        if not subset_sum_exists(pool, goal):
            uncovered.append({"order_id": order.order_id,
                              "amount_due": order.amount_due,
                              "remaining_goal_after_pin": goal,
                              "available_receipt_amounts": sorted(pool)})
    return {"pinned_receipt": receipt.receipt_id,
            "target_order": target.order_id,
            "orders_without_exact_cover": uncovered}


def classify_for_refund(case: NormalizedCase, refund_order_id: str,
                        refund_payer: str) -> dict[str, Any]:
    orders = case.orders
    receipts = case.receipts
    target = orders[refund_order_id]
    settled = [o for o in orders.values() if o.declared_settled]
    settled_ids = {o.order_id for o in settled}
    canonical = sorted(receipts.values(), key=lambda r: r.receipt_id)
    solutions = enumerate_reconciliations(settled, canonical)

    if not solutions:
        disputed = []
        for order in sorted(settled, key=lambda o: o.order_id):
            pool = [r.amount for r in canonical if receipt_admissible_for(r, order)]
            if not subset_sum_exists(pool, order.amount_due):
                disputed.append({"order_id": order.order_id,
                                 "amount_due": order.amount_due,
                                 "admissible_receipt_amounts": sorted(pool),
                                 "reason_code": RC_ORDER_UNCOVERABLE})
        return {"feasible": False, "reason_code": RC_NO_SOLUTION,
                "reason": "不存在任何可行对账：至少一笔已声明结清订单无法由其可用实收条恰好凑足。",
                "disputed_orders": disputed,
                "settled_order_ids": sorted(settled_ids), "solutions": []}

    must: list[str] = []
    possible: list[dict[str, Any]] = []
    never: list[dict[str, Any]] = []
    for receipt in canonical:
        on_target = [s for s in solutions if s[receipt.receipt_id] == refund_order_id]
        # A receipt is forced only when EVERY feasible reconciliation assigns
        # it to the refund order; being held in some solutions already makes
        # it non-forced.
        if len(on_target) == len(solutions):
            must.append(receipt.receipt_id)
        elif on_target:
            with_sol = on_target[0]
            without_sol = next(s for s in solutions
                               if s[receipt.receipt_id] != refund_order_id)
            possible.append({
                "receipt_id": receipt.receipt_id,
                "reconciliation_assigning_to_order":
                    _solution_view(with_sol, orders, receipts),
                "reconciliation_not_assigning_to_order":
                    _solution_view(without_sol, orders, receipts),
            })
        else:
            if refund_order_id not in receipt.eligible_order_ids:
                reason_code = RC_NOT_ELIGIBLE
                reason = (f"实收条 {receipt.receipt_id} 的可归订单集合为 "
                          f"{sorted(receipt.eligible_order_ids)}，不含订单 {refund_order_id}。")
                detail = {"eligible_order_ids": sorted(receipt.eligible_order_ids)}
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
        "feasible": True, "reason_code": None, "reason": None,
        "settled_order_ids": sorted(settled_ids),
        "feasible_reconciliation_count": len(solutions),
        "solutions_truncated": len(solutions) >= ENGINE_SOLUTION_CAP,
        "must_receipts": sorted(must),
        "possible_receipts": possible,
        "never_receipts": never,
        "example_reconciliation": _solution_view(solutions[0], orders, receipts),
    }


def audit_input_digest(case: NormalizedCase, refund_order_id: str,
                       refund_payer: str) -> str:
    return canonical_sha256({
        "orders": [case.orders[k].normalized() for k in sorted(case.orders)],
        "receipts": [case.receipts[k].normalized() for k in sorted(case.receipts)],
        "amendments": case.amendments,
        "refund_request": {"order_id": refund_order_id, "payer": refund_payer},
    })


# ------------------------------- bundle load --------------------------------

def _key_path(key_map: dict[str, str], key_id: str, trust_dir: Path) -> Path:
    return trust_dir / key_map.get(key_id, f"{key_id}.pub.pem")


def load_case(bundle: Path) -> tuple[NormalizedCase, dict[str, str], dict[str, Any]]:
    manifest = load_json(bundle / "manifest.json")
    trust_dir = bundle / manifest.get("trust_dir", "trust")
    key_map = load_json(trust_dir / "keys.json") if (trust_dir / "keys.json").is_file() else {}

    errors: list[dict[str, str]] = []
    file_hashes: dict[str, str] = {}
    raw_orders: dict[str, dict[str, Any]] = {}
    raw_receipts: dict[str, dict[str, Any]] = {}
    raw_copies: list[dict[str, Any]] = []
    amendments: list[dict[str, Any]] = []

    for entry in manifest.get("artifacts", []):
        aid = entry["id"]
        path = bundle / entry["path"]
        if not path.is_file():
            errors.append({"code": "artifact-missing", "artifact_id": aid,
                           "message": f"缺少工件 {entry['path']}"})
            continue
        file_hashes[aid] = sha256_file(path)
        envelope = load_json(path)
        data = envelope.get("data", {})
        pub = _key_path(key_map, envelope.get("key_id", ""), trust_dir)
        ok, detail = verify_ed25519(data, envelope.get("signature_b64", ""), pub)
        if not ok:
            errors.append({"code": "signature-invalid", "artifact_id": aid,
                           "message": detail})
        kind = entry.get("kind", data.get("type", ""))
        if kind in {"order", "subscription-order"}:
            raw_orders[data["order_id"]] = data
        elif kind in {"receipt", "payment-receipt"}:
            rid = data["receipt_id"]
            if rid in raw_receipts:
                errors.append({"code": RC_ID_CONFLICT, "artifact_id": aid,
                               "message": f"实收条编号重复：{rid}"})
            raw_receipts[rid] = data
        elif kind in {"copy", "payment-receipt-copy"}:
            raw_copies.append({"artifact_id": aid, "data": data})
        elif kind in {"amendment", "order-amendment"}:
            amendments.append(data)

    copies: list[dict[str, str]] = []
    for item in raw_copies:
        data = item["data"]
        ref = data.get("original_receipt", {})
        original_id = ref.get("artifact_id", "")
        expected_hash = ref.get("envelope_sha256", "")
        actual_hash = file_hashes.get(original_id)
        if actual_hash is None:
            errors.append({"code": RC_COPY_MISSING, "artifact_id": item["artifact_id"],
                           "message": f"转存件引用的原收据 {original_id} 不在包内"})
            continue
        if actual_hash != expected_hash:
            errors.append({"code": RC_COPY_HASH, "artifact_id": item["artifact_id"],
                           "message": "转存件所钉原收据哈希与实际不符",
                           "expected": expected_hash, "actual": actual_hash})
            continue
        original_rid = original_id.split(":", 1)[1]
        original = raw_receipts.get(original_rid)
        restated = data.get("restated", {})
        comparable = {
            "receipt_id": original_rid,
            "payer": original.get("payer") if original else None,
            "amount": original.get("amount") if original else None,
            "currency": original.get("currency") if original else None,
            "receipt_date": original.get("receipt_date") if original else None,
            "eligible_order_ids": sorted(original.get("eligible_order_ids", []))
            if original else None,
            "source_library": original.get("source_library") if original else None,
        }
        if restated != comparable:
            errors.append({"code": RC_COPY_MISMATCH, "artifact_id": item["artifact_id"],
                           "message": "转存件重述字段与原收据不一致",
                           "restated": restated, "original": comparable})
            continue
        copies.append({"copy_id": data.get("copy_id", item["artifact_id"]),
                       "original_receipt_id": original_rid,
                       "holding_library": data.get("holding_library", "")})

    settled_overrides: dict[str, bool] = {}
    for data in sorted(amendments, key=lambda d: d.get("issued_at", "")):
        if data.get("action") == "reopen":
            settled_overrides[data["order_id"]] = bool(data.get("declared_settled"))

    orders = {
        oid: Order(oid, int(d["amount_due"]), d.get("currency", "CNY"),
                   d["payable_from"], d["payable_to"],
                   settled_overrides.get(oid, bool(d["declared_settled"])))
        for oid, d in raw_orders.items()
    }
    receipts = {
        rid: Receipt(rid, d["payer"], int(d["amount"]), d["receipt_date"],
                     tuple(sorted(d["eligible_order_ids"])),
                     d.get("source_library", ""))
        for rid, d in raw_receipts.items()
    }
    return (NormalizedCase(orders=orders, receipts=receipts, copies=copies,
                           amendments=amendments, errors=errors),
            file_hashes, {"manifest": manifest, "raw_receipts": raw_receipts})


def resolve_bundle(raw: str) -> tuple[Path, str | None]:
    p = Path(raw).resolve()
    cleanup = None
    if p.is_file() and p.suffix.lower() == ".zip":
        td = tempfile.mkdtemp(prefix="audit-bundle-zip-")
        cleanup = td
        with zipfile.ZipFile(p) as zf:
            zf.extractall(td)
        p = Path(td)
    if p.is_file() and p.name == "manifest.json":
        p = p.parent
    if p.is_dir() and not (p / "manifest.json").is_file():
        manifests = sorted(p.glob("**/manifest.json"),
                           key=lambda q: len(q.relative_to(p).parts))
        if manifests:
            p = manifests[0].parent
    return p, cleanup


def verify_policy_envelope(bundle: Path, manifest: dict[str, Any]) -> list[str]:
    errors = []
    policy_path = bundle / manifest.get("policy", "audit-policy.json")
    if not policy_path.is_file():
        return [f"policy missing: {policy_path}"]
    trust_dir = bundle / manifest.get("trust_dir", "trust")
    key_map = load_json(trust_dir / "keys.json") if (trust_dir / "keys.json").is_file() else {}
    envelope = load_json(policy_path)
    pub = _key_path(key_map, envelope.get("key_id", ""), trust_dir)
    ok, detail = verify_ed25519(envelope["data"], envelope.get("signature_b64", ""), pub)
    if not ok:
        errors.append(f"policy signature invalid: {detail}")
    return errors


# ------------------------------ audit command ------------------------------

def _find_conclusion(bundle: Path) -> Path | None:
    reviews = bundle / "reviews"
    if not reviews.is_dir():
        return None
    candidates = sorted(reviews.glob("auditor-*.json"))
    return candidates[0] if candidates else None


def cmd_audit(args: argparse.Namespace) -> int:
    bundle, cleanup = resolve_bundle(args.bundle)
    try:
        case, _hashes, diag = load_case(bundle)
        manifest = diag["manifest"]
        policy_errors = verify_policy_envelope(bundle, manifest)

        order_id = args.order or (manifest.get("refund_request") or {}).get("order_id")
        payer = args.payer or (manifest.get("refund_request") or {}).get("payer")

        report: dict[str, Any] = {
            "bundle": str(bundle),
            "case_id": manifest.get("case_id"),
            "verification_errors": case.errors + [{"code": "policy", "message": m}
                                                   for m in policy_errors],
        }
        if case.errors or policy_errors:
            report["ok"] = False
            report["outcome"] = "dispute"
            report["summary"] = ("来源版本核验未全部通过；按规程先出争议件，不得出具退款结论。")
        elif not order_id or order_id not in case.orders:
            report["ok"] = False
            report["outcome"] = "usage"
            report["summary"] = f"需要有效的 --order；簿内订单={sorted(case.orders)}"
        else:
            recomputed = classify_for_refund(case, order_id, payer or "")
            recomputed["input_digest"] = audit_input_digest(case, order_id, payer or "")
            recomputed["cross_library_copies"] = case.copies
            report["recomputed"] = recomputed
            report["outcome"] = "dispute" if not recomputed["feasible"] else "conclusion"

            conclusion_path = Path(args.conclusion) if args.conclusion else _find_conclusion(bundle)
            if conclusion_path is not None:
                env = load_json(conclusion_path)
                trust_dir = bundle / manifest.get("trust_dir", "trust")
                key_map = load_json(trust_dir / "keys.json") if (trust_dir / "keys.json").is_file() else {}
                ok, detail = verify_ed25519(
                    env["data"], env.get("signature_b64", ""),
                    _key_path(key_map, env.get("key_id", ""), trust_dir))
                report["published_conclusion"] = {
                    "path": str(conclusion_path), "signature_valid": ok, "detail": detail,
                    "type": env["data"].get("type"),
                }
                published = env["data"].get("result", {})
                mismatches = []
                if not ok:
                    mismatches.append("auditor signature invalid")
                if published.get("feasible") != recomputed["feasible"]:
                    mismatches.append("feasible differs")
                if recomputed["feasible"]:
                    for field_name in ("must_receipts", "input_digest"):
                        if published.get(field_name) != recomputed.get(field_name):
                            mismatches.append(f"{field_name} differs")
                    pub_possible = {p["receipt_id"] for p in published.get("possible_receipts", [])}
                    rec_possible = {p["receipt_id"] for p in recomputed.get("possible_receipts", [])}
                    if pub_possible != rec_possible:
                        mismatches.append("possible_receipts set differs")
                    pub_never = {n["receipt_id"] for n in published.get("never_receipts", [])}
                    rec_never = {n["receipt_id"] for n in recomputed.get("never_receipts", [])}
                    if pub_never != rec_never:
                        mismatches.append("never_receipts set differs")
                report["published_conclusion"]["mismatches"] = mismatches
                report["ok"] = ok and not mismatches and recomputed["feasible"]
            else:
                report["ok"] = recomputed["feasible"]
            report["summary"] = (
                "无可行对账，应出具争议件。" if not recomputed["feasible"]
                else f"可行对账 {recomputed['feasible_reconciliation_count']} 种；"
                     f"必属={recomputed['must_receipts']}。")

        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            _print_audit_text(report)
        return 0 if report["ok"] else 2
    finally:
        if cleanup:
            shutil.rmtree(cleanup, ignore_errors=True)


def _print_audit_text(report: dict[str, Any]) -> None:
    print("=" * 78)
    print(f"Subscription-payment audit: {report.get('case_id')}")
    print("=" * 78)
    for err in report.get("verification_errors", []):
        print(f"[FAIL] {err.get('code')}: {err.get('message')}")
    rec = report.get("recomputed")
    if rec:
        if not rec["feasible"]:
            print(f"[DISPUTE] {rec['reason']}")
            for d in rec.get("disputed_orders", []):
                print(f"           订单 {d['order_id']} 应 {d['amount_due']}，"
                      f"可用面额 {d['admissible_receipt_amounts']}")
        else:
            print(f"[INFO] 可行对账数: {rec['feasible_reconciliation_count']}")
            print(f"[MUST]   必属原单的实收条: {rec['must_receipts']}")
            for p in rec.get("possible_receipts", []):
                print(f"[MAYBE]  {p['receipt_id']} 可归也可不归；两种完整对账已在 JSON 报告中给出")
            for n in rec.get("never_receipts", []):
                print(f"[NEVER]  {n['receipt_id']}: ({n['reason_code']}) {n['reason']}")
            print(f"[INFO] 示例对账: {json.dumps(rec['example_reconciliation']['assignment'], ensure_ascii=False)}")
    pub = report.get("published_conclusion")
    if pub:
        status = "PASS" if pub.get("signature_valid") and not pub.get("mismatches") else "FAIL"
        print(f"[{status}] 已发布审计结论核验: {pub.get('path')} (mismatches={pub.get('mismatches')})")
    print("-" * 78)
    print(report.get("summary", ""))


# ------------------------------ refund command -----------------------------

def _load_refund_log(path: Path, trust_dir: Path, key_map: dict[str, str]) -> tuple[list[dict[str, Any]], list[str]]:
    records, errors = [], []
    if not path.is_file():
        return records, [f"refund log missing: {path}"]
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        env = json.loads(line)
        ok, detail = verify_ed25519(
            env["data"], env.get("signature_b64", ""),
            _key_path(key_map, env.get("key_id", ""), trust_dir))
        if not ok:
            errors.append(f"refund record signature invalid: {detail}")
        records.append(env)
    return records, errors


def cmd_refund(args: argparse.Namespace) -> int:
    bundle, cleanup = resolve_bundle(args.bundle)
    try:
        case, _hashes, diag = load_case(bundle)
        manifest = diag["manifest"]
        trust_dir = bundle / manifest.get("trust_dir", "trust")
        key_map = load_json(trust_dir / "keys.json") if (trust_dir / "keys.json").is_file() else {}
        report: dict[str, Any] = {"bundle": str(bundle), "checks": []}

        if case.errors:
            report["ok"] = False
            report["summary"] = "证据核验失败，不得办理退款。"
            report["verification_errors"] = case.errors
            print(json.dumps(report, ensure_ascii=False, indent=2) if args.json else report["summary"])
            return 2

        request_path = Path(args.request) if args.request else bundle / "cashier" / "refund-request.json"
        request = load_json(request_path)
        now = args.now or request.get("now") or datetime.now(timezone.utc).isoformat()
        receipt_id = request["receipt_id"]
        order_id = request["order_id"]
        payer = request["payer"]
        requested = int(request["requested_amount"])

        conclusion_path = Path(args.conclusion) if args.conclusion else _find_conclusion(bundle)
        if conclusion_path is None:
            report["ok"] = False
            report["summary"] = "缺少审计员结论，出纳不得自行判断必属性。"
            print(json.dumps(report, ensure_ascii=False, indent=2) if args.json else report["summary"])
            return 2
        env = load_json(conclusion_path)
        ok, detail = verify_ed25519(
            env["data"], env.get("signature_b64", ""),
            _key_path(key_map, env.get("key_id", ""), trust_dir))
        result = env["data"].get("result", {})
        must = result.get("must_receipts", [])
        report["conclusion_signature_valid"] = ok
        report["must_receipts"] = must

        retention_path = bundle / "cashier" / "retention-policy.json"
        retention_days = 90
        if retention_path.is_file():
            pol_env = load_json(retention_path)
            pol_ok, pol_detail = verify_ed25519(
                pol_env["data"], pol_env.get("signature_b64", ""),
                _key_path(key_map, pol_env.get("key_id", ""), trust_dir))
            report["retention_policy_signature_valid"] = pol_ok
            if not pol_ok:
                report["checks"].append({"id": "gate-retention-policy", "pass": False,
                                         "message": pol_detail})
            retention_days = int(pol_env["data"].get("retention_days", retention_days))

        log_paths = [Path(p) for p in (args.refund_log or [])]
        default_log = bundle / "cashier" / "other-counter-refunds.jsonl"
        if default_log.is_file() and default_log not in log_paths:
            log_paths.append(default_log)
        refund_records: list[dict[str, Any]] = []
        log_errors: list[str] = []
        for log_path in log_paths:
            recs, errs = _load_refund_log(log_path, trust_dir, key_map)
            refund_records.extend(recs)
            log_errors.extend(errs)

        receipt = diag["raw_receipts"].get(receipt_id)
        already = sum(int(e["data"]["amount"]) for e in refund_records
                      if e.get("data", {}).get("receipt_id") == receipt_id)

        def gate(gate_id: bool, gate_name: str, passed: bool, message: str, **extra: Any) -> None:
            report["checks"].append({"id": gate_id, "gate": gate_name,
                                     "pass": bool(passed), "message": message, **extra})

        gate("gate-must-receipt", "必属原单", ok and receipt_id in must,
             f"结论必属集合 {must}；目标 {receipt_id}", must_receipts=must)
        if receipt is None:
            gate("gate-receipt-known", "实收条存在", False, f"找不到 {receipt_id}")
            allowed = False
        else:
            gate("gate-receipt-known", "实收条存在", True, receipt_id)
            gate("gate-payer", "具名付款人", receipt["payer"] == payer,
                 f"条上付款人 {receipt['payer']!r} vs 申请 {payer!r}")
            day = parse_iso(receipt["receipt_date"])
            deadline = day + timedelta(days=retention_days)
            in_window = parse_iso(now) <= deadline
            gate("gate-retention", "退款保留期", in_window,
                 f"收款日 {receipt['receipt_date']}，保留期截止 "
                 f"{deadline.isoformat().replace('+00:00', 'Z')}，当前 {now}")
            remaining = int(receipt["amount"]) - already
            gate("gate-balance", "可退余额", requested <= remaining,
                 f"面额 {receipt['amount']} - 已退 {already} = 余额 {remaining}，申请 {requested}",
                 face_amount=receipt["amount"], already_refunded=already, remaining=remaining)
            gate("gate-amount-positive", "金额为正", requested > 0, f"申请 {requested}")
            allowed = all(c["pass"] for c in report["checks"]) and not log_errors

        report["log_errors"] = log_errors
        report["allowed"] = bool(allowed)
        report["summary"] = ("准予退款。" if allowed else
                             "拒绝退款：" + ", ".join(c["id"] for c in report["checks"] if not c["pass"])
                             + (f"; {log_errors}" if log_errors else ""))
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print("=" * 78)
            print(f"Cashier refund decision: {manifest.get('case_id')} / {receipt_id}")
            print("=" * 78)
            for c in report["checks"]:
                print(f"[{'PASS' if c['pass'] else 'FAIL'}] {c['id']}: {c['message']}")
            print("-" * 78)
            print(report["summary"])
        return 0 if allowed else 2
    finally:
        if cleanup:
            shutil.rmtree(cleanup, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Independent subscription-payment audit verifier")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("audit", help="verify evidence and recompute the auditor conclusion")
    a.add_argument("bundle")
    a.add_argument("--order")
    a.add_argument("--payer")
    a.add_argument("--conclusion")
    a.add_argument("--json", action="store_true")
    a.set_defaults(func=cmd_audit)

    r = sub.add_parser("refund", help="apply the cashier refund gates")
    r.add_argument("bundle")
    r.add_argument("--conclusion")
    r.add_argument("--request")
    r.add_argument("--refund-log", action="append", default=[])
    r.add_argument("--now")
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=cmd_refund)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:  # noqa: BLE001
        print(f"audit verifier error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
