"""Build the subscription-payment audit scenario deliverables.

Cases follow the story in the task statement:

* ``refund-lifecycle`` -- orders A/B of 5 each, receipts x (A only),
  y (A or B), plus an out-of-window receipt, a receipt whose eligibility set
  excludes A, and a surplus receipt; the z package arrives as a separate
  cross-library bundle;
* ``refund-lifecycle-z-arrived`` -- same case with z and its relay copy merged,
  so x stops being a must-receipt of A;
* ``multi-cover`` -- one order of 8 covered 3+5, with an extra slip that can be
  added in the mutation lab to demonstrate held surplus;
* ``dispute-uncoverable`` -- one order of 5 with two receipts of 3: no exact
  cover exists, so a dispute artifact must be produced;
* tampered variants -- bad signature, bad copy hash, duplicate receipt id;
* three cashier refund bundles -- happy path (partial counter refund),
  retention expired, and receipt no longer a must-receipt.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from .audit import (
    AUDIT_BUNDLE_DIR,
    AUDIT_DIR,
    SCENARIO_NOW,
    AuditBundle,
    build_audit_policy,
    ensure_audit_authorities,
)
from .audit_cashier import (
    CASHIER_KEY,
    ensure_cashier_state,
    make_refund_envelope,
)
from .audit_ops import build_conclusion
from .common import (
    DELIVERABLES,
    PRIVATE,
    read_json,
    write_json,
    write_signed_json,
)

PAYER_ZHANG = "张三"
PAYER_LI = "李四"


# ------------------------------ main audit case ----------------------------

def build_refund_lifecycle() -> tuple[Path, Path]:
    name = "refund-lifecycle"
    b = AuditBundle(name, "AUDIT-REFUND-LIFECYCLE",
                    "老单 A/B 的必属、可属、不可属与异馆 z 并入审计")

    # --- Story core: orders A/B of 5 each, both declared settled. ----------
    # A carries a narrow payment window so the later receipt g is excluded by
    # the window rule; x is dated inside the window and still covers A.
    b.add_order("A", 5, payable_from="2026-09-01", payable_to="2026-10-31")
    b.add_order("B", 5)
    # x=5 can only settle A; y=5 may settle A or B (same named payer 张三).
    b.add_receipt("x", PAYER_ZHANG, 5, "2026-10-08", ["A"])
    b.add_receipt("y", PAYER_ZHANG, 5, "2026-10-09", ["A", "B"])
    # g is on paper allowed for A but dated outside A's window; it can never
    # be assigned to A even though its eligibility set names A.
    b.add_receipt("g", PAYER_LI, 5, "2026-11-12", ["A"])

    # --- never / not-eligible: w's eligibility set excludes A --------------
    # w can only serve order W, which it alone covers; it never reaches A.
    b.add_order("W", 5)
    b.add_receipt("w", PAYER_LI, 5, "2026-10-09", ["W"])

    # --- possible category: order P of 5 has two interchangeable 5 slips ---
    # Either p1 or p2 may cover P while the other is held: two complete,
    # distinct reconciliations, which the conclusion must both present.
    b.add_order("P", 5)
    b.add_receipt("p1", PAYER_LI, 5, "2026-10-09", ["P"])
    b.add_receipt("p2", PAYER_LI, 5, "2026-10-10", ["P"])

    # --- never / forced-break: q=2 is admissible for A on paper, but adding
    # it to A leaves a 3 remainder that no remaining slips can form (5-only),
    # so no complete reconciliation can assign q to A.
    b.add_receipt("q", PAYER_LI, 2, "2026-10-10", ["A"])

    # --- never / outside-window: narrow order M, m inside, u outside -------
    b.add_order("M", 5, payable_from="2026-02-01", payable_to="2026-02-28")
    b.add_receipt("m", PAYER_LI, 5, "2026-02-10", ["M"])
    b.add_receipt("u", PAYER_LI, 5, "2026-05-05", ["M"])

    # --- window exclusion relative to order A: g is eligible for A on paper
    # but dated outside A's narrow payment window, while A is still exactly
    # covered inside the window by x.  g2 covers the separate G order.
    # (A's window is narrowed via its own order envelope below.)
    b.add_order("G", 5, payable_from="2026-02-01", payable_to="2026-02-28")
    b.add_receipt("g2", PAYER_LI, 5, "2026-02-12", ["G"])

    # --- reopened order N: v is outside N's window and nothing in-window ---
    # exists, so the merchant reopens N (signed amendment); its exact-cover
    # duty is withdrawn and v becomes held money awaiting later claim.
    b.add_order("N", 5, payable_from="2026-03-01", payable_to="2026-03-31")
    b.add_receipt("v", PAYER_ZHANG, 5, "2026-05-02", ["N"])
    b.add_amendment("N", "reopen", "窗口内无在窗实收条，商户重开该单继续征订，结清义务撤销。",
                    declared_settled=False, issued_at="2026-11-18T09:00:00Z")

    b.seal_ledger()
    b.write_manifest({"refund_request": {"order_id": "A", "payer": PAYER_ZHANG}})
    bundle = b.bundle
    build_conclusion(bundle, "A", PAYER_ZHANG)
    # A second audit target exercising the possible category on order P.
    build_conclusion(bundle, "P", PAYER_LI, out_name="auditor-conclusion-P.json")
    b.zip()

    # Second published case: the cross-library z package has been verified and
    # merged.  z=5, same payer, also eligible for A, so x stops being forced.
    name2 = "refund-lifecycle-z-arrived"
    b2 = AuditBundle(name2, "AUDIT-REFUND-LIFECYCLE-Z",
                     "异馆 z 包验明并入后，x 不再必属 A")
    b2.add_order("A", 5, payable_from="2026-09-01", payable_to="2026-10-31")
    b2.add_order("B", 5)
    b2.add_receipt("x", PAYER_ZHANG, 5, "2026-10-08", ["A"])
    b2.add_receipt("y", PAYER_ZHANG, 5, "2026-10-09", ["A", "B"])
    b2.add_receipt("g", PAYER_LI, 5, "2026-11-12", ["A"])
    b2.add_order("W", 5)
    b2.add_receipt("w", PAYER_LI, 5, "2026-10-09", ["W"])
    b2.add_order("P", 5)
    b2.add_receipt("p1", PAYER_LI, 5, "2026-10-09", ["P"])
    b2.add_receipt("p2", PAYER_LI, 5, "2026-10-10", ["P"])
    b2.add_receipt("q", PAYER_LI, 2, "2026-10-10", ["A"])
    b2.add_order("M", 5, payable_from="2026-02-01", payable_to="2026-02-28")
    b2.add_receipt("m", PAYER_LI, 5, "2026-02-10", ["M"])
    b2.add_receipt("u", PAYER_LI, 5, "2026-05-05", ["M"])
    b2.add_order("G", 5, payable_from="2026-02-01", payable_to="2026-02-28")
    b2.add_receipt("g2", PAYER_LI, 5, "2026-02-12", ["G"])
    b2.add_order("N", 5, payable_from="2026-03-01", payable_to="2026-03-31")
    b2.add_receipt("v", PAYER_ZHANG, 5, "2026-05-02", ["N"])
    b2.add_amendment("N", "reopen", "窗口内无在窗实收条，商户重开该单继续征订，结清义务撤销。",
                    declared_settled=False, issued_at="2026-11-18T09:00:00Z")
    # z arrives as a cross-library package: original receipt + relay copy,
    # same independent id semantics -- re-storage is still the same money.
    b2.add_receipt("z", PAYER_ZHANG, 5, "2026-10-11", ["A"],
                   source_library="城东分馆")
    b2.add_copy("COPY-z", "z", holding_library="城东分馆")
    b2.seal_ledger()
    b2.write_manifest({"refund_request": {"order_id": "A", "payer": PAYER_ZHANG}})
    build_conclusion(b2.bundle, "A", PAYER_ZHANG)
    b2.zip()
    return bundle, b2.bundle


# ------------------------------ multi-cover --------------------------------

def build_multi_cover() -> Path:
    b = AuditBundle("multi-cover", "AUDIT-MULTI-COVER",
                    "一单 8 由 3+5 凑足，余条可留待认领")
    b.add_order("C", 8)
    b.add_receipt("r3", PAYER_ZHANG, 3, "2026-10-07", ["C"])
    b.add_receipt("r5", PAYER_ZHANG, 5, "2026-10-07", ["C"])
    b.seal_ledger()
    b.write_manifest({"refund_request": {"order_id": "C", "payer": PAYER_ZHANG}})
    build_conclusion(b.bundle, "C", PAYER_ZHANG)
    b.zip()
    return b.bundle


# -------------------------------- dispute ----------------------------------

def build_dispute() -> Path:
    b = AuditBundle("dispute-uncoverable", "AUDIT-DISPUTE-UNCOVERABLE",
                    "整单 5 仅有两张 3，无法恰好凑足，须先出争议件")
    b.add_order("D", 5)
    b.add_receipt("s1", PAYER_LI, 3, "2026-10-07", ["D"])
    b.add_receipt("s2", PAYER_LI, 3, "2026-10-07", ["D"])
    b.seal_ledger()
    b.write_manifest({"refund_request": {"order_id": "D", "payer": PAYER_LI}})
    build_conclusion(b.bundle, "D", PAYER_LI)
    b.zip()
    return b.bundle


# ----------------------------- negative variants ---------------------------

def _copy_variant(src_name: str, dst_name: str, case_id: str, mutate) -> Path:
    src = AUDIT_BUNDLE_DIR / src_name
    dst = AUDIT_BUNDLE_DIR / dst_name
    if dst.exists():
        import shutil
        shutil.rmtree(dst)
    import shutil
    shutil.copytree(src, dst)
    # Drop any auditor conclusion from the parent case; the failure is in the
    # evidence itself and must be reported before a conclusion is possible.
    reviews = dst / "reviews"
    if reviews.exists():
        shutil.rmtree(reviews)
    mutate(dst)
    manifest = read_json(dst / "manifest.json")
    manifest["case_id"] = case_id
    write_json(dst / "manifest.json", manifest)
    base = AUDIT_BUNDLE_DIR / dst.name
    return Path(shutil.make_archive(str(base), "zip", root_dir=dst.parent, base_dir=dst.name))


def build_tamper_variants() -> list[Path]:
    import shutil

    def break_signature(dst: Path) -> None:
        target = dst / "receipts" / "x.json"
        env = read_json(target)
        env["data"]["amount"] = 999  # edit after signing; signature left intact
        write_json(target, env)

    def break_copy_hash(dst: Path) -> None:
        copy_path = dst / "copies" / "COPY-z.json"
        env = read_json(copy_path)
        env["data"]["original_receipt"]["envelope_sha256"] = "0" * 64
        write_json(copy_path, env)

    def duplicate_id(dst: Path) -> None:
        # Re-sign a second receipt envelope that reuses receipt id x.
        from .audit import audit_private_key
        data = {
            "type": "payment-receipt",
            "receipt_id": "x",
            "payer": PAYER_LI,
            "amount": 1,
            "currency": "CNY",
            "receipt_date": "2026-10-15",
            "eligible_order_ids": ["A", "B"],
            "source_library": "总馆",
            "issued_at": SCENARIO_NOW,
        }
        write_signed_json(dst / "receipts" / "x-dup.json", data,
                          "payment-clerk-2026", audit_private_key("payment-clerk-2026"))
        manifest = read_json(dst / "manifest.json")
        manifest["artifacts"].append(
            {"id": "receipt:x-dup", "path": "receipts/x-dup.json", "kind": "receipt"})
        write_json(dst / "manifest.json", manifest)

    paths = [
        _copy_variant("refund-lifecycle", "tampered-receipt-signature",
                      "AUDIT-TAMPER-SIGNATURE", break_signature),
        _copy_variant("refund-lifecycle-z-arrived", "tampered-copy-hash",
                      "AUDIT-TAMPER-COPY-HASH", break_copy_hash),
        _copy_variant("refund-lifecycle", "tampered-duplicate-receipt-id",
                      "AUDIT-TAMPER-DUP-ID", duplicate_id),
    ]
    return paths


# --------------------------- cashier refund cases --------------------------

def _refund_bundle(name: str, case_id: str, title: str, *,
                   receipt_id: str, payer: str, amount: int, receipt_date: str,
                   now: str,
                   extra_receipts: list[tuple[str, int]] | None = None) -> Path:
    """A small self-contained bundle for the independent refund gate checks.

    With only the target receipt it is necessarily a must-receipt.  Passing
    ``extra_receipts`` (same amount, also only eligible for R) makes the order
    interchangeably coverable, so an honest audit yields *no* must-receipt --
    this models a later equivalent package arriving, as z does for order A.
    """
    b = AuditBundle(name, case_id, title)
    b.add_order("R", amount, payable_from="2026-01-01", payable_to="2026-12-31")
    b.add_receipt(receipt_id, payer, amount, receipt_date, ["R"])
    for extra_id, extra_amount in extra_receipts or []:
        b.add_receipt(extra_id, payer, extra_amount, receipt_date, ["R"])
    b.seal_ledger()
    b.write_manifest()
    build_conclusion(b.bundle, "R", payer,
                     out_name=f"auditor-conclusion-{name}.json")
    # Cashier retention policy envelope.
    policy_data = {
        "type": "cashier-retention-policy",
        "issued_at": now,
        "retention_days": 90,
        "description": "出纳实际退款保留期 90 天。",
    }
    write_signed_json(b.bundle / "cashier" / "retention-policy.json",
                      policy_data, CASHIER_KEY, PRIVATE / "keys" / f"{CASHIER_KEY}.pem")
    # Refund request under test.
    write_json(b.bundle / "cashier" / "refund-request.json", {
        "receipt_id": receipt_id,
        "order_id": "R",
        "payer": payer,
        "requested_amount": 3,
        "now": now,
    })
    return b.bundle


def build_cashier_refund_cases() -> list[Path]:
    ensure_cashier_state()
    bundles: list[Path] = []

    # 1. Happy path: another counter already refunded 2 of x; main cashier may
    #    refund at most 3 more, and x is a must-receipt within retention.
    happy = _refund_bundle(
        "refund-happy", "AUDIT-REFUND-HAPPY",
        "x 必属原单、另柜已退 2、本柜最多再退 3",
        receipt_id="x", payer=PAYER_ZHANG, amount=5,
        receipt_date="2026-10-08", now=SCENARIO_NOW)
    # Simulate the other counter's signed, separately exported refund log.
    # It is only written into that counter's export file, never into this
    # cashier's own running log, so the two streams cannot double-count.
    other_counter = happy / "cashier" / "other-counter-refunds.jsonl"
    other_env = make_refund_envelope("x", "R", PAYER_ZHANG, 2, source="城西分柜",
                                     note="题设：另柜已退 2")
    other_counter.write_text(
        json.dumps(other_env, ensure_ascii=False) + "\n", encoding="utf-8")
    bundles.append(happy)

    # 2. Retention expired: receipt is old; every gate passes except retention.
    expired = _refund_bundle(
        "refund-retention-expired", "AUDIT-REFUND-EXPIRED",
        "实收条超出出纳退款保留期",
        receipt_id="old1", payer=PAYER_LI, amount=5,
        receipt_date="2026-01-01", now=SCENARIO_NOW)
    bundles.append(expired)

    # 3. Not a must-receipt: a second interchangeable slip m2 means order R is
    #    coverable with m1 held, so an honest audit yields no must-receipt and
    #    the cashier must stop new refunds against m1 (mirrors z arriving for A).
    not_must = _refund_bundle(
        "refund-not-must", "AUDIT-REFUND-NOT-MUST",
        "审计结论变更后该条不再必属原单，出纳须停止新增退款",
        receipt_id="m1", payer=PAYER_ZHANG, amount=5,
        receipt_date="2026-10-08", now=SCENARIO_NOW,
        extra_receipts=[("m2", 5)])
    bundles.append(not_must)

    for bundle in bundles:
        # Zip each cashier case for the external reviewer.
        import shutil
        base = AUDIT_BUNDLE_DIR / bundle.name
        shutil.make_archive(str(base), "zip", root_dir=bundle.parent, base_dir=bundle.name)
    return bundles


# --------------------------------- entry -----------------------------------

def build_audit_all() -> dict[str, Path]:
    AUDIT_BUNDLE_DIR.mkdir(parents=True, exist_ok=True)
    ensure_audit_authorities()
    build_audit_policy()
    life, life_z = build_refund_lifecycle()
    multi = build_multi_cover()
    dispute = build_dispute()
    tampered = build_tamper_variants()
    cashier_cases = build_cashier_refund_cases()

    for root, _dirs, files in os.walk(AUDIT_DIR):
        os.chmod(root, 0o755)
        for name in files:
            p = Path(root) / name
            if name.endswith(".py"):
                os.chmod(p, 0o755)
            else:
                try:
                    os.chmod(p, 0o644)
                except PermissionError:
                    pass
    # The standalone verifier is copied into every audit bundle and must be
    # executable when a stranger unpacks a ZIP on another machine.
    verifier = DELIVERABLES / "audit_independent.py"
    if verifier.exists():
        os.chmod(verifier, 0o755)
    return {
        "refund_lifecycle": life,
        "refund_lifecycle_z": life_z,
        "multi_cover": multi,
        "dispute": dispute,
        "tampered": tampered,
        "cashier_refund_cases": cashier_cases,
        "audit_policy": DELIVERABLES / "audit-policy.json",
    }
