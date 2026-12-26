"""
Appendix A1 - Firewall policy simulation (Question 1, part c)

PURPOSE
    Shows that the proposed firewall rule base follows least privilege:
    anything not explicitly allowed is denied ("default deny").
    This is a SIMULATION. It does not touch any real network or firewall.

HOW IT WORKS
    1. The addressing plan of Appendix C1 is read from C1_addressing_plan.csv.
       It maps each subnet (10.<campus>.<VLAN>.0/24) to a security ZONE.
    2. Every source and destination address in a test is converted to its zone.
    3. The rule base is read top to bottom. The FIRST matching rule wins.
    4. If no rule matches, the packet is denied (default deny).
    5. Each test case states what SHOULD happen. The script compares it with
       what DID happen and prints PASS or FAIL.

RUN
    python A1_firewall_policy_test.py          run all tests
    python A1_firewall_policy_test.py --plan   also show the addressing plan

    Keep C1_addressing_plan.csv in the same folder as this script.
    Python 3.9 or newer. No extra libraries are needed.

OUTPUT
    Printed table of results, and A1_firewall_test_results.csv (same folder).
"""
import argparse
import csv
import ipaddress
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLAN_FILE = HERE / "C1_addressing_plan.csv"
RESULTS_FILE = HERE / "A1_firewall_test_results.csv"


# ---------------------------------------------------------------------------
# 1. Addressing plan (Appendix C1)
# ---------------------------------------------------------------------------
def load_plan(path):
    """Read the addressing plan: a list of (network, zone code, csv row)."""
    plan = []
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            plan.append((ipaddress.ip_network(row["subnet"]), row["zone_code"], row))
    return plan


try:
    PLAN = load_plan(PLAN_FILE)
except FileNotFoundError:
    sys.exit(f"Cannot find {PLAN_FILE.name}. Keep it in the same folder as this script.")

INTERNAL_RANGE = ipaddress.ip_network("10.0.0.0/8")


def zone_of(ip_text):
    """Return the zone of an address: a planned zone, UNKNOWN_INTERNAL or INTERNET."""
    ip = ipaddress.ip_address(ip_text)
    for network, zone, _ in PLAN:
        if ip in network:
            return zone
    if ip in INTERNAL_RANGE:
        return "UNKNOWN_INTERNAL"      # a 10.x address that is not in the plan
    return "INTERNET"


# ---------------------------------------------------------------------------
# 2. Rule base (Table 2 of the report): first match wins, default deny
# ---------------------------------------------------------------------------
USERS = {"ADMIN", "STAFF", "STUDENT", "LAB", "RESEARCH"}
ANY = None
# (id, source zones, destination zones, protocol, ports, action, purpose)
RULES = [
    ("R01", {"MGMT"}, {"ADMIN", "STAFF", "STUDENT", "LAB", "RESEARCH", "SERVERS", "DMZ", "GUEST", "QUARANTINE"},
     "tcp", {22, 443}, "ALLOW", "Administrators manage devices from the management zone only"),
    ("R02", {"INTERNET", "ADMIN", "STAFF", "STUDENT", "LAB", "RESEARCH", "SERVERS", "DMZ", "GUEST",
             "QUARANTINE", "VPN_USERS"}, {"MGMT"}, ANY, ANY, "DENY", "Nobody else may reach the management zone"),
    ("R03", {"QUARANTINE"}, {"DMZ"}, "tcp", {443}, "ALLOW", "Quarantined devices reach the remediation portal only"),
    ("R04", {"QUARANTINE"}, {"DMZ"}, "udp", {53}, "ALLOW", "Quarantined devices may resolve names"),
    ("R05", {"QUARANTINE"}, {"ANY"}, ANY, ANY, "DENY", "Everything else from quarantine is blocked"),
    ("R06", {"GUEST"}, {"INTERNET"}, "tcp", {80, 443}, "ALLOW", "Guests get web access only"),
    ("R07", {"GUEST"}, {"INTERNET"}, "udp", {53}, "ALLOW", "Guests may resolve names"),
    ("R08", {"GUEST"}, {"ANY"}, ANY, ANY, "DENY", "Guests can never reach any internal zone"),
    ("R09", USERS, {"DMZ"}, "udp", {53}, "ALLOW", "Internal DNS resolver"),
    ("R10", USERS, {"DMZ"}, "tcp", {443}, "ALLOW", "Intranet / portal web access"),
    ("R11", USERS, {"SERVERS"}, "tcp", {443}, "ALLOW", "Web applications only (e-learning, records, ERP)"),
    ("R12", USERS, {"INTERNET"}, "tcp", {80, 443}, "ALLOW", "Outbound web browsing"),
    ("R13", {"INTERNET"}, {"DMZ"}, "tcp", {80, 443, 25}, "ALLOW", "Public website and mail gateway"),
    ("R14", {"DMZ"}, {"SERVERS"}, "tcp", {3306}, "ALLOW", "Public web servers talk to the database only"),
    ("R15", {"DMZ"}, {"INTERNET"}, "tcp", {25, 443}, "ALLOW", "Mail and updates from DMZ"),
    ("R16", {"DMZ"}, {"INTERNET"}, "udp", {53}, "ALLOW", "DMZ resolver forwards queries"),
    ("R17", {"SERVERS"}, {"INTERNET"}, "tcp", {443}, "ALLOW", "Server updates over HTTPS"),
    ("R18", {"VPN_USERS"}, {"SERVERS"}, "tcp", {443}, "ALLOW", "Remote users reach web applications only"),
]


def matches(rule, src_zone, dst_zone, proto, port):
    """True if the packet fits every part of the rule."""
    _, srcs, dsts, rule_proto, rule_ports, _, _ = rule
    if src_zone not in srcs:
        return False
    if "ANY" not in dsts and dst_zone not in dsts:
        return False
    if rule_proto is not None and rule_proto != proto:
        return False
    if rule_ports is not None and port not in rule_ports:
        return False
    return True


def evaluate(src, dst, proto, port):
    """Return (action, rule id) for a packet. First match wins, else default deny."""
    src_zone, dst_zone = zone_of(src), zone_of(dst)
    for rule in RULES:
        if matches(rule, src_zone, dst_zone, proto, port):
            return rule[5], rule[0]
    return "DENY", "DEFAULT"


# ---------------------------------------------------------------------------
# 3. Test cases: (description, source, destination, protocol, port, expected)
# ---------------------------------------------------------------------------
TESTS = [
    ("Kampala student -> e-learning server (HTTPS)", "10.1.30.55", "10.1.60.10", "tcp", 443, "ALLOW"),
    ("Student -> server SSH", "10.1.30.55", "10.1.60.10", "tcp", 22, "DENY"),
    ("Student -> admin PC remote desktop", "10.1.30.55", "10.1.10.20", "tcp", 3389, "DENY"),
    ("Mbale student -> Kampala server (over VPN)", "10.2.30.14", "10.1.60.10", "tcp", 443, "ALLOW"),
    ("Staff -> records server (HTTPS)", "10.1.20.7", "10.1.60.12", "tcp", 443, "ALLOW"),
    ("Staff -> switch management SSH", "10.1.20.7", "10.1.80.5", "tcp", 22, "DENY"),
    ("Jump host (MGMT) -> server SSH", "10.1.80.10", "10.1.60.10", "tcp", 22, "ALLOW"),
    ("Guest -> Internet web", "10.1.70.40", "8.8.8.8", "tcp", 443, "ALLOW"),
    ("Guest -> internal server", "10.1.70.40", "10.1.60.10", "tcp", 443, "DENY"),
    ("Gulu guest -> Kampala server", "10.3.70.8", "10.1.60.10", "tcp", 443, "DENY"),
    ("Internet -> public website (DMZ)", "203.0.113.9", "10.1.65.10", "tcp", 443, "ALLOW"),
    ("Internet -> internal server", "203.0.113.9", "10.1.60.10", "tcp", 443, "DENY"),
    ("Internet -> staff PC file sharing", "203.0.113.9", "10.1.20.7", "tcp", 445, "DENY"),
    ("DMZ web server -> database", "10.1.65.10", "10.1.60.20", "tcp", 3306, "ALLOW"),
    ("DMZ web server -> admin PC (lateral move)", "10.1.65.10", "10.1.10.5", "tcp", 445, "DENY"),
    ("Quarantined PC -> remediation portal", "10.1.90.30", "10.1.65.50", "tcp", 443, "ALLOW"),
    ("Quarantined PC -> Internet", "10.1.90.30", "8.8.8.8", "tcp", 443, "DENY"),
    ("Quarantined PC -> server", "10.1.90.30", "10.1.60.10", "tcp", 443, "DENY"),
    ("Remote VPN user -> web application", "10.9.0.15", "10.1.60.10", "tcp", 443, "ALLOW"),
    ("Remote VPN user -> staff PC remote desktop", "10.9.0.15", "10.1.20.7", "tcp", 3389, "DENY"),
    ("Research -> Internet web", "10.1.50.9", "1.1.1.1", "tcp", 443, "ALLOW"),
    ("Lab PC -> Internet file-sharing port", "10.1.40.12", "198.51.100.7", "tcp", 6881, "DENY"),
    ("Server -> Internet HTTPS updates", "10.1.60.10", "198.51.100.20", "tcp", 443, "ALLOW"),
    ("Server -> Internet mail (spam relay)", "10.1.60.10", "198.51.100.25", "tcp", 25, "DENY"),
    ("Student -> internal DNS resolver", "10.1.30.55", "10.1.65.53", "udp", 53, "ALLOW"),
    ("Student -> outside DNS directly", "10.1.30.55", "8.8.8.8", "udp", 53, "DENY"),
    ("Unplanned address 10.7.1.5 -> server", "10.7.1.5", "10.1.60.10", "tcp", 443, "DENY"),
]


# ---------------------------------------------------------------------------
# 4. Output
# ---------------------------------------------------------------------------
def show_plan():
    """Print the addressing plan that was read from C1_addressing_plan.csv."""
    print("=" * 78)
    print("APPENDIX C1 - ADDRESSING PLAN LOADED FROM C1_addressing_plan.csv")
    print("=" * 78)
    print(f"{'Campus':<14}{'VLAN':<6}{'Zone code':<13}{'Subnet':<16}Zone name")
    print("-" * 78)
    for network, zone, row in PLAN:
        print(f"{row['campus']:<14}{row['vlan']:<6}{zone:<13}{str(network):<16}{row['zone_name']}")
    print("-" * 78)
    print(f"{len(PLAN)} subnets loaded.\n")


def main():
    parser = argparse.ArgumentParser(description="Appendix A1 firewall policy simulation")
    parser.add_argument("--plan", action="store_true", help="also print the addressing plan")
    args = parser.parse_args()

    if args.plan:
        show_plan()

    rows, passed = [], 0
    print("=" * 100)
    print("APPENDIX A1 - FIREWALL POLICY TEST (first match wins, default deny)")
    print("=" * 100)
    print(f"{'#':>2}  {'Test case':<46} {'Result':<6} {'Rule':<8} {'Expected':<8} Status")
    print("-" * 100)
    for n, (desc, src, dst, proto, port, expected) in enumerate(TESTS, 1):
        action, rule_id = evaluate(src, dst, proto, port)
        status = "PASS" if action == expected else "FAIL"
        passed += status == "PASS"
        print(f"{n:>2}  {desc:<46} {action:<6} {rule_id:<8} {expected:<8} {status}")
        rows.append([n, desc, src, dst, proto, port, action, rule_id, expected, status])
    print("-" * 100)
    print(f"Summary: {passed} of {len(TESTS)} tests passed. Rules: {len(RULES)} (+ default deny).")

    with open(RESULTS_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["no", "test", "source", "destination", "protocol", "port",
                         "result", "rule", "expected", "status"])
        writer.writerows(rows)
    print(f"Results saved to {RESULTS_FILE.name}")


if __name__ == "__main__":
    main()
