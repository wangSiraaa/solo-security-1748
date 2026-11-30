"""Bundle loading, auditor conclusions, and operator amendments.

The cooperative side uses this module to:

* load a signed audit bundle into the engine's :class:`NormalizedCase` while
  re-verifying every envelope against the published trust anchors;
* have the simulated remote auditor sign a conclusion (or a dispute);
* let an operator amend a working copy: import a cross-library package, add a
  small receipt, or reopen an order that was declared settled.

The stranger-side equivalent (no cabinet imports) is
``deliverables/audit_independent.py``.
"""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from .audit import (
    RC_COPY_HASH,
    RC_COPY_MISSING,
    RC_COPY_MISMATCH,
    RC_ID_CONFLICT,
    SCENARIO_NOW,
    AuditBundle,
    NormalizedCase,
    Order,
    Receipt,
    audit_input_digest,
    audit_private_key,
    classify_for_refund,
)
from .common import (
    read_json,
    sha256_file,
    verify_signature,
    write_json,
    write_signed_json,
)


# ------------------------------- loading -----------------------------------

def _key_path(key_map: dict[str, str], key_id: str, trust_dir: Path) -> Path:
    rel = key_map.get(key_id, f"{key_id}.pub.pem")
    return trust_dir / rel


def load_case(bundle: Path, *, verify_signatures: bool = True
              ) -> tuple[NormalizedCase, dict[str, str], dict[str, Any]]:
    """Parse and verify a bundle; returns (case, file_hashes, diagnostics)."""
    bundle = Path(bundle)
    manifest = read_json(bundle / "manifest.json")
    trust_dir = bundle / manifest.get("trust_dir", "trust")
    key_map = read_json(trust_dir / "keys.json") if (trust_dir / "keys.json").is_file() else {}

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
        envelope = read_json(path)
        data = envelope.get("data", {})
        if verify_signatures:
            pub = _key_path(key_map, envelope.get("key_id", ""), trust_dir)
            ok, detail = verify_signature(data, envelope.get("signature_b64", ""), pub)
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

    # Cross-library copies never create new money: each must point at an
    # original receipt whose envelope hash and core fields match.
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
                           "message": f"转存件所钉原收据哈希与实际不符：{expected_hash} != {actual_hash}",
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

    # Apply amendments in signed order; reopening removes the exact-cover duty.
    settled_overrides: dict[str, bool] = {}
    for data in sorted(amendments, key=lambda d: d.get("issued_at", "")):
        if data.get("action") == "reopen":
            settled_overrides[data["order_id"]] = bool(data.get("declared_settled"))

    orders: dict[str, Order] = {}
    for oid, data in raw_orders.items():
        orders[oid] = Order(
            order_id=oid,
            amount_due=int(data["amount_due"]),
            currency=data.get("currency", "CNY"),
            payable_from=data["payable_from"],
            payable_to=data["payable_to"],
            declared_settled=settled_overrides.get(oid, bool(data["declared_settled"])),
        )

    receipts: dict[str, Receipt] = {}
    for rid, data in raw_receipts.items():
        receipts[rid] = Receipt(
            receipt_id=rid,
            payer=data["payer"],
            amount=int(data["amount"]),
            receipt_date=data["receipt_date"],
            eligible_order_ids=tuple(sorted(data["eligible_order_ids"])),
            source_library=data.get("source_library", ""),
        )

    case = NormalizedCase(orders=orders, receipts=receipts,
                          copies=copies, amendments=amendments, errors=errors)
    diagnostics = {"manifest": manifest, "file_hashes": file_hashes,
                   "raw_receipts": raw_receipts}
    return case, file_hashes, diagnostics


# --------------------------- auditor conclusion ----------------------------

def build_conclusion(bundle: Path, refund_order_id: str, refund_payer: str, *,
                     now: str = SCENARIO_NOW,
                     out_name: str | None = None) -> dict[str, Any]:
    """Run the full audit and write a signed auditor conclusion/dispute."""
    bundle = Path(bundle)
    case, file_hashes, diag = load_case(bundle)
    manifest = diag["manifest"]
    ledger_hash = file_hashes.get("ledger", "")

    if case.errors:
        result = {
            "feasible": False,
            "reason_code": "evidence-verification-failed",
            "reason": "来源版本核验未全部通过，审计员不得在争议件之外出具结论。",
            "verification_errors": case.errors,
        }
        data_type = "audit-dispute"
        artifact_id = f"dispute:{refund_order_id}"
    else:
        if refund_order_id not in case.orders:
            raise KeyError(f"退款所指订单 {refund_order_id} 不在征订簿内")
        result = classify_for_refund(case, refund_order_id, refund_payer)
        result["input_digest"] = audit_input_digest(case, refund_order_id, refund_payer)
        result["cross_library_copies"] = case.copies
        data_type = "audit-dispute" if not result["feasible"] else "audit-conclusion"
        artifact_id = (f"dispute:{refund_order_id}" if not result["feasible"]
                       else f"conclusion:{refund_order_id}")

    suffix = "dispute" if data_type == "audit-dispute" else "conclusion"
    out_name = out_name or f"auditor-{suffix}-{refund_order_id}.json"
    data = {
        "type": data_type,
        f"{suffix}_id": f"AUDIT-{manifest['case_id']}-{refund_order_id}-{now[:10]}",
        "issued_at": now,
        "auditor": "remote-auditor-2026",
        "case_id": manifest["case_id"],
        "ledger_envelope_sha256": ledger_hash,
        "refund_request": {"order_id": refund_order_id, "payer": refund_payer},
        "result": result,
    }
    out_path = bundle / "reviews" / out_name
    write_signed_json(out_path, data, "remote-auditor-2026",
                      audit_private_key("remote-auditor-2026"))
    return {"path": out_path, "artifact_id": artifact_id, "envelope": read_json(out_path)}


# --------------------------- operator amendments ---------------------------

def _refresh_manifest(bundle: Path, new_entries: list[dict[str, str]]) -> None:
    manifest_path = bundle / "manifest.json"
    manifest = read_json(manifest_path)
    known = {e["id"] for e in manifest["artifacts"]}
    for entry in new_entries:
        if entry["id"] not in known:
            manifest["artifacts"].append(entry)
        if entry["kind"] == "order" and entry["id"].split(":", 1)[1] not in manifest.get("order_ids", []):
            manifest.setdefault("order_ids", []).append(entry["id"].split(":", 1)[1])
        if entry["kind"] == "receipt":
            rid = entry["id"].split(":", 1)[1]
            if rid not in manifest.get("receipt_ids", []):
                manifest.setdefault("receipt_ids", []).append(rid)
    write_json(manifest_path, manifest)


def add_cross_library_package(work_bundle: Path, receipt_id: str, payer: str,
                              amount: int, receipt_date: str,
                              eligible_order_ids: list[str], *,
                              holding_library: str = "城东分馆",
                              now: str = SCENARIO_NOW) -> dict[str, str]:
    """Import another library's package: original receipt plus a relay copy."""
    builder = AuditBundle.__new__(AuditBundle)  # reuse signing helpers only
    builder.bundle = work_bundle
    rel = f"receipts/{receipt_id}.json"
    data = {
        "type": "payment-receipt",
        "receipt_id": receipt_id,
        "payer": payer,
        "amount": amount,
        "currency": "CNY",
        "receipt_date": receipt_date,
        "eligible_order_ids": sorted(eligible_order_ids),
        "source_library": holding_library,
        "issued_at": now,
    }
    write_signed_json(work_bundle / rel, data, "payment-clerk-2026",
                      audit_private_key("payment-clerk-2026"))
    original_hash = sha256_file(work_bundle / rel)

    copy_id = f"COPY-{receipt_id}"
    copy_rel = f"copies/{copy_id}.json"
    copy_data = {
        "type": "payment-receipt-copy",
        "copy_id": copy_id,
        "holding_library": holding_library,
        "issued_at": now,
        "original_receipt": {
            "artifact_id": f"receipt:{receipt_id}",
            "envelope_sha256": original_hash,
        },
        "restated": {
            "receipt_id": receipt_id,
            "payer": payer,
            "amount": amount,
            "currency": "CNY",
            "receipt_date": receipt_date,
            "eligible_order_ids": sorted(eligible_order_ids),
            "source_library": holding_library,
        },
    }
    write_signed_json(work_bundle / copy_rel, copy_data, "relay-library-2026",
                      audit_private_key("relay-library-2026"))
    entries = [
        {"id": f"receipt:{receipt_id}", "path": rel, "kind": "receipt"},
        {"id": f"copy:{copy_id}", "path": copy_rel, "kind": "copy"},
    ]
    _refresh_manifest(work_bundle, entries)
    return {"receipt": rel, "copy": copy_rel}


def add_small_receipt(work_bundle: Path, receipt_id: str, payer: str, amount: int,
                      receipt_date: str, eligible_order_ids: list[str], *,
                      source_library: str = "总馆",
                      now: str = SCENARIO_NOW) -> str:
    """Add one differently-sized receipt (a receipt cannot be split, so a
    whole new small slip is the only way to make change)."""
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
        "issued_at": now,
    }
    write_signed_json(work_bundle / rel, data, "payment-clerk-2026",
                      audit_private_key("payment-clerk-2026"))
    _refresh_manifest(work_bundle,
                      [{"id": f"receipt:{receipt_id}", "path": rel, "kind": "receipt"}])
    return rel


def reopen_order(work_bundle: Path, order_id: str, reason: str, *,
                 now: str = SCENARIO_NOW) -> str:
    """Merchant reopens a declared-settled order, withdrawing its exact-cover
    duty.  The original order envelope is never edited; a signed amendment is
    appended, exactly like the renewal-chain mutation discipline."""
    manifest = read_json(work_bundle / "manifest.json")
    existing = [e for e in manifest["artifacts"] if e["kind"] == "amendment"]
    rel = f"amendments/amendment-{order_id}-{len(existing) + 1:02d}.json"
    data = {
        "type": "order-amendment",
        "amendment_id": f"AMEND-{order_id}-reopen",
        "order_id": order_id,
        "action": "reopen",
        "declared_settled": False,
        "reason": reason,
        "issued_at": now,
    }
    write_signed_json(work_bundle / rel, data, "merchant-book-2023",
                      audit_private_key("merchant-book-2023"))
    _refresh_manifest(work_bundle,
                      [{"id": f"amendment:{order_id}:reopen", "path": rel,
                        "kind": "amendment"}])
    return rel


def stage_bundle(src_bundle: Path, dst_dir: Path, new_name: str) -> Path:
    """Copy a published bundle into an operator working directory."""
    target = Path(dst_dir) / new_name
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(src_bundle, target)
    return target
