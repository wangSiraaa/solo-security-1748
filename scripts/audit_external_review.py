#!/usr/bin/env python3
"""Independent external review for the subscription-payment audit line.

Mirrors the discipline of ``external_review.py``: every case is staged from a
published ZIP into a fresh temporary directory and verified by a new Python
process running only the self-contained ``audit_independent.py`` carried inside
that staging tree.  The cooperative cabinet is never opened and the builder
package is never imported.

It covers:

* the refund lifecycle (must / possible with two full reconciliations / three
  never-reasons), before and after the cross-library z package arrives;
* multi-receipt exact cover and the no-solution dispute artifact;
* the three evidence tamper variants;
* the three cashier refund gates (partial counter refund, retention expired,
  no-longer-must);
* operator amendments exercised on a working copy (import a cross-library
  package, add a small receipt, reopen an order), each independently re-audited.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

os.umask(0o022)

ROOT = Path(__file__).resolve().parent.parent
# The operator-amendment lab drives the cabinet CLI helpers, so it needs the
# builder on sys.path; every actual *verification* still spawns a separate
# process that imports only the verifier inside the staged ZIP.
sys.path.insert(0, str(ROOT))
BUNDLES = ROOT / "deliverables" / "audits" / "bundles"
REVIEWS = ROOT / "deliverables" / "audits" / "reviews"
VERIFIER_NAME = "audit_independent.py"


def extract(zip_path: Path, dest: Path) -> Path:
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(dest)
    manifests = list(dest.glob("**/manifest.json"))
    if len(manifests) != 1:
        raise RuntimeError(f"{zip_path}: expected one manifest, found {len(manifests)}")
    return manifests[0].parent


def run_verifier(stage: Path, bundle: Path, *args: str) -> tuple[int, dict[str, Any]]:
    verifier = bundle / VERIFIER_NAME
    if not verifier.is_file():
        raise RuntimeError(f"{VERIFIER_NAME} missing from staged bundle {bundle}")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "HOME": str(stage), "PYTHONDONTWRITEBYTECODE": "1",
           "LANG": os.environ.get("LANG", "C.UTF-8")}
    proc = subprocess.run([sys.executable, str(verifier), *args],
                          cwd=stage, env=env, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError:
        report = {"ok": None, "summary": "non-JSON output",
                  "stdout": proc.stdout, "stderr": proc.stderr}
    return proc.returncode, report


# ----------------------------- expectation cases ----------------------------

def audit_cases() -> list[dict[str, Any]]:
    return [
        {
            "name": "10-refund-lifecycle-order-A",
            "zip": "refund-lifecycle.zip",
            "args": ("audit", "BUNDLE", "--order", "A", "--payer", "张三", "--json"),
            "expect_rc": 0,
            "must": ["x"], "possible": [],
            "never_codes": {"q": "forced-assignment-breaks-exact-cover",
                            "g": "receipt-outside-order-window",
                            "w": "receipt-not-eligible-for-order"},
        },
        {
            "name": "11-refund-lifecycle-order-P-possible",
            "zip": "refund-lifecycle.zip",
            "args": ("audit", "BUNDLE", "--order", "P", "--payer", "李四",
                     "--conclusion", "BUNDLE/reviews/auditor-conclusion-P.json", "--json"),
            "expect_rc": 0,
            "must": [], "possible": ["p1", "p2"],
        },
        {
            "name": "12-z-arrived-x-no-longer-must",
            "zip": "refund-lifecycle-z-arrived.zip",
            "args": ("audit", "BUNDLE", "--order", "A", "--payer", "张三", "--json"),
            "expect_rc": 0,
            "must": [], "possible": ["x", "z"],
            "copies": [{"copy_id": "COPY-z", "original_receipt_id": "z"}],
        },
        {
            "name": "13-multi-cover-exact-sum",
            "zip": "multi-cover.zip",
            "args": ("audit", "BUNDLE", "--json"),
            "expect_rc": 0,
            "must": ["r3", "r5"], "possible": [],
        },
        {
            "name": "14-dispute-no-feasible-reconciliation",
            "zip": "dispute-uncoverable.zip",
            "args": ("audit", "BUNDLE", "--json"),
            "expect_rc": 2,
            "dispute_order": "D",
        },
        {
            "name": "15-tampered-receipt-signature",
            "zip": "tampered-receipt-signature.zip",
            "args": ("audit", "BUNDLE", "--json"),
            "expect_rc": 2,
            "error_codes": ["signature-invalid"],
        },
        {
            "name": "16-tampered-copy-hash",
            "zip": "tampered-copy-hash.zip",
            "args": ("audit", "BUNDLE", "--json"),
            "expect_rc": 2,
            "error_codes": ["copy-reference-hash"],
        },
        {
            "name": "17-tampered-duplicate-receipt-id",
            "zip": "tampered-duplicate-receipt-id.zip",
            "args": ("audit", "BUNDLE", "--json"),
            "expect_rc": 2,
            "error_codes": ["receipt-id-conflict"],
        },
    ]


def refund_cases() -> list[dict[str, Any]]:
    return [
        {"name": "20-refund-happy-partial-counter",
         "zip": "refund-happy.zip", "expect_allowed": True},
        {"name": "21-refund-retention-expired",
         "zip": "refund-retention-expired.zip", "expect_allowed": False,
         "failed_gate": "gate-retention"},
        {"name": "22-refund-not-must-after-new-evidence",
         "zip": "refund-not-must.zip", "expect_allowed": False,
         "failed_gate": "gate-must-receipt"},
    ]


def check_audit_case(case: dict[str, Any], stage: Path) -> dict[str, Any]:
    bundle = extract(BUNDLES / case["zip"], stage / case["name"])
    args = tuple(str(bundle) if a == "BUNDLE" else
                 a.replace("BUNDLE", str(bundle)) for a in case["args"])
    rc, report = run_verifier(stage, bundle, *args)
    failures: list[str] = []
    if rc != case["expect_rc"]:
        failures.append(f"rc {rc} != {case['expect_rc']}")

    if "error_codes" in case:
        got = {e.get("code") for e in report.get("verification_errors", [])}
        for code in case["error_codes"]:
            if code not in got:
                failures.append(f"missing verification error {code}; got {sorted(got)}")
    elif "dispute_order" in case:
        rec = report.get("recomputed", {})
        if rec.get("feasible") is not False:
            failures.append("expected infeasible dispute")
        orders = {d.get("order_id") for d in rec.get("disputed_orders", [])}
        if case["dispute_order"] not in orders:
            failures.append(f"dispute order missing; got {orders}")
    else:
        rec = report.get("recomputed", {})
        if rec.get("must_receipts") != case.get("must"):
            failures.append(f"must {rec.get('must_receipts')} != {case.get('must')}")
        possible = [p["receipt_id"] for p in rec.get("possible_receipts", [])]
        if sorted(possible) != sorted(case.get("possible", [])):
            failures.append(f"possible {possible} != {case.get('possible')}")
        if "never_codes" in case:
            never = {n["receipt_id"]: n["reason_code"] for n in rec.get("never_receipts", [])}
            for rid, code in case["never_codes"].items():
                if never.get(rid) != code:
                    failures.append(f"never {rid}={never.get(rid)} != {code}")
        if "copies" in case:
            got = report.get("recomputed", {}).get("cross_library_copies", [])
            for want in case["copies"]:
                if not any(g.get("copy_id") == want["copy_id"]
                           and g.get("original_receipt_id") == want["original_receipt_id"]
                           for g in got):
                    failures.append(f"copy collapse missing: {want}")
        # Possible receipts must carry two complete, distinct reconciliations.
        for p in rec.get("possible_receipts", []):
            a = p.get("reconciliation_assigning_to_order", {})
            b = p.get("reconciliation_not_assigning_to_order", {})
            if not a.get("exact_cover_holds") or not b.get("exact_cover_holds"):
                failures.append(f"{p['receipt_id']}: paired reconciliation must both exact-cover")
            if a.get("assignment") == b.get("assignment"):
                failures.append(f"{p['receipt_id']}: two reconciliations must differ")
        pub = report.get("published_conclusion")
        if pub is not None and pub.get("mismatches"):
            failures.append(f"published conclusion mismatches: {pub['mismatches']}")

    return {"case": case["name"], "zip": case["zip"], "passed": not failures,
            "exit_code": rc, "failures": failures, "summary": report.get("summary")}


def check_refund_case(case: dict[str, Any], stage: Path) -> dict[str, Any]:
    bundle = extract(BUNDLES / case["zip"], stage / case["name"])
    rc, report = run_verifier(stage, bundle, "refund", str(bundle), "--json")
    failures: list[str] = []
    if report.get("allowed") != case["expect_allowed"]:
        failures.append(f"allowed {report.get('allowed')} != {case['expect_allowed']}")
    if "failed_gate" in case:
        failed = {c["id"] for c in report.get("checks", []) if not c["pass"]}
        if case["failed_gate"] not in failed:
            failures.append(f"expected gate {case['failed_gate']} in {sorted(failed)}")
    return {"case": case["name"], "zip": case["zip"], "passed": not failures,
            "exit_code": rc, "failures": failures, "summary": report.get("summary")}


def check_operator_amendments(stage: Path) -> list[dict[str, Any]]:
    """Exercise import / add-receipt / reopen using the cabinet CLI, then have
    the independent verifier re-audit the resulting working copy from disk."""
    from cooplib.audit_ops import (
        add_cross_library_package,
        add_small_receipt,
        reopen_order,
        stage_bundle,
    )

    results: list[dict[str, Any]] = []
    workdir = stage / "operator-work"
    workdir.mkdir(parents=True, exist_ok=True)

    # 1. Import a cross-library package (z-like) into the lifecycle bundle.
    #    The bundle's stale auditor conclusion now mismatches (rc 2); the
    #    independently recomputed classification is what we assert on.
    work = stage_bundle(BUNDLES / "refund-lifecycle", workdir, "op-import")
    add_cross_library_package(work, "z2", "张三", 5, "2026-10-11", ["A"],
                              holding_library="城西分馆")
    rc, report = run_verifier(stage, work, "audit", str(work),
                              "--order", "A", "--payer", "张三", "--json")
    rec = report.get("recomputed", {})
    possible_ids = [p["receipt_id"] for p in rec.get("possible_receipts", [])]
    copies = rec.get("cross_library_copies", [])
    copy_ok = any(c.get("original_receipt_id") == "z2" for c in copies)
    ok = rec.get("feasible") and "x" in possible_ids and "z2" in possible_ids and copy_ok
    results.append({"case": "30-operator-import-cross-library", "passed": ok,
                    "exit_code": rc,
                    "failures": [] if ok else
                    [f"possible={possible_ids}, copies={copies}"],
                    "summary": report.get("summary")})

    # 2. Add a small receipt to the multi-cover bundle; the new indivisible
    #    slip cannot be split into the 3+5 cover, so it is held surplus while
    #    the original two receipts remain the must-cover set.
    work2 = stage_bundle(BUNDLES / "multi-cover", workdir, "op-add-receipt")
    add_small_receipt(work2, "r1", "张三", 1, "2026-10-08", ["C"])
    rc, report = run_verifier(stage, work2, "audit", str(work2), "--json")
    rec = report.get("recomputed", {})
    held = rec.get("example_reconciliation", {}).get("held_receipts", [])
    # rc 2 is expected here: the evidence changed so the bundle's old
    # conclusion no longer matches; the recomputed classification is the claim.
    ok = rec.get("feasible") and "r1" in held and rec.get("must_receipts") == ["r3", "r5"]
    results.append({"case": "31-operator-add-small-receipt-held", "passed": ok,
                    "exit_code": rc,
                    "failures": [] if ok else [f"held={held}, must={rec.get('must_receipts')}"],
                    "summary": report.get("summary")})

    # 3. Reopen an order: its exact-cover duty is withdrawn by a signed
    #    amendment, so the previously infeasible case becomes feasible with no
    #    settled orders left to cover.
    work3 = stage_bundle(BUNDLES / "dispute-uncoverable", workdir, "op-reopen")
    reopen_order(work3, "D", "商户复核后重开该单，撤销结清声明。")
    rc, report = run_verifier(stage, work3, "audit", str(work3),
                              "--order", "D", "--payer", "李四", "--json")
    rec = report.get("recomputed", {})
    ok = rec.get("feasible") is True and rec.get("settled_order_ids") == []
    results.append({"case": "32-operator-reopen-withdraws-cover-duty", "passed": ok,
                    "exit_code": rc,
                    "failures": [] if ok else [f"feasible={rec.get('feasible')}, "
                                               f"settled={rec.get('settled_order_ids')}"],
                    "summary": report.get("summary")})
    return results


def write_summary(results: list[dict[str, Any]]) -> None:
    REVIEWS.mkdir(parents=True, exist_ok=True)
    (REVIEWS / "audit-external-review.json").write_text(
        json.dumps({"passed": sum(r["passed"] for r in results),
                    "total": len(results), "results": results},
                   ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# Subscription-payment audit external review", "",
        f"Passed expectations: **{sum(r['passed'] for r in results)}/{len(results)}**", "",
        "All ZIPs were staged into fresh temporary directories and verified by a new",
        "process using only the self-contained audit_independent.py in each bundle.", "",
        "| Case | Exit | Result | Failures |", "|---|---:|---|---|",
    ]
    for r in results:
        lines.append(f"| {r['case']} | {r.get('exit_code', '-')} | "
                     f"{'PASS' if r['passed'] else 'FAIL'} | "
                     f"{'; '.join(r.get('failures', []))} |")
    (REVIEWS / "AUDIT_EXTERNAL_REVIEW.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="audit-external-") as td:
        stage = Path(td)
        for case in audit_cases():
            try:
                results.append(check_audit_case(case, stage))
            except Exception as exc:  # noqa: BLE001
                results.append({"case": case["name"], "passed": False,
                                "failures": [f"reviewer exception: {type(exc).__name__}: {exc}"]})
        for case in refund_cases():
            try:
                results.append(check_refund_case(case, stage))
            except Exception as exc:  # noqa: BLE001
                results.append({"case": case["name"], "passed": False,
                                "failures": [f"reviewer exception: {type(exc).__name__}: {exc}"]})
        try:
            results.extend(check_operator_amendments(stage))
        except Exception as exc:  # noqa: BLE001
            results.append({"case": "3x-operator-amendments", "passed": False,
                            "failures": [f"reviewer exception: {type(exc).__name__}: {exc}"]})

    for r in results:
        print(f"{'PASS' if r['passed'] else 'FAIL'} {r['case']}"
              + (f" :: {r['failures']}" if not r['passed'] else ""))
    write_summary(results)
    print(f"\nWrote {REVIEWS / 'AUDIT_EXTERNAL_REVIEW.md'}")
    return 0 if all(r["passed"] for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
