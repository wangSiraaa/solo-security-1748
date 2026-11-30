# Subscription-payment audit external review

Passed expectations: **14/14**

All ZIPs were staged into fresh temporary directories and verified by a new
process using only the self-contained audit_independent.py in each bundle.

| Case | Exit | Result | Failures |
|---|---:|---|---|
| 10-refund-lifecycle-order-A | 0 | PASS |  |
| 11-refund-lifecycle-order-P-possible | 0 | PASS |  |
| 12-z-arrived-x-no-longer-must | 0 | PASS |  |
| 13-multi-cover-exact-sum | 0 | PASS |  |
| 14-dispute-no-feasible-reconciliation | 2 | PASS |  |
| 15-tampered-receipt-signature | 2 | PASS |  |
| 16-tampered-copy-hash | 2 | PASS |  |
| 17-tampered-duplicate-receipt-id | 2 | PASS |  |
| 20-refund-happy-partial-counter | 0 | PASS |  |
| 21-refund-retention-expired | 2 | PASS |  |
| 22-refund-not-must-after-new-evidence | 2 | PASS |  |
| 30-operator-import-cross-library | 2 | PASS |  |
| 31-operator-add-small-receipt-held | 2 | PASS |  |
| 32-operator-reopen-withdraws-cover-duty | 2 | PASS |  |
