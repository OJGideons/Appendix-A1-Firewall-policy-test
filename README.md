# Appendix A1: Firewall Policy Test

Source code for the Advanced Computer Networks exam (Question 1, part c).

It simulates the proposed firewall rule base (first match wins, default deny).
It does not touch any real network or firewall.

## Files

| File | Purpose |
|---|---|
| `A1_firewall_policy_test.py` | The simulation: 18 rules and 27 test cases |
| `C1_addressing_plan.csv` | Addressing plan read by the script |
| `A1_firewall_test_results.csv` | Results written by the script |
| `screenshot_test_results.png` | Terminal output of the test run |
| `screenshot_addressing_plan.png` | Terminal output of the addressing plan |

## How to run

Python 3.9 or newer. No extra libraries are needed.

    python3 A1_firewall_policy_test.py
    python3 A1_firewall_policy_test.py --plan

Result: 27 of 27 tests pass.
