import csv
import re
from collections import defaultdict
from datetime import date, datetime, timedelta

# Pattern for Failed and Accepted OpenSSH lines
PATTERN = re.compile(
    r"^(?P<time>\w{3}\s+\d+ \d\d:\d\d:\d\d) .*sshd.*: "
    r"(?P<result>Failed|Accepted) (?:password|publickey) for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+)"
)

THRESHOLD = 5
WINDOW = timedelta(minutes=10)

# For each IP, keep its failed and accepted attempts as (time, user)
attempts = defaultdict(lambda: {"Failed": [], "Accepted": []})

# The log has no year, so we work it out while reading.
today = date.today()
year = None
last_month = None

with open("auth.log") as log_file:
    for line in log_file:
        match = PATTERN.search(line)
        if match:
            month = datetime.strptime(match["time"][:3], "%b").month
            day = int(match["time"][4:6])
            if year is None:
                # A first entry dated later than today must be from last year.
                year = today.year
                if (month, day) > (today.month, today.day):
                    year -= 1
            elif last_month == 12 and month == 1:
                year += 1  # the log has crossed into a new year
            last_month = month
            when = datetime.strptime(f"{year} " + match["time"], "%Y %b %d %H:%M:%S")
            attempts[match["ip"]][match["result"]].append((when, match["user"]))

findings = []

for ip, data in attempts.items():
    failures = sorted(data["Failed"])

    # Find bursts. Overlapping windows are joined into one burst.
    bursts = []
    for start in range(len(failures) - THRESHOLD + 1):
        end = start + THRESHOLD - 1
        if failures[end][0] - failures[start][0] <= WINDOW:
            if bursts and start <= bursts[-1][1]:
                bursts[-1][1] = end
            else:
                bursts.append([start, end])

    for start, end in bursts:
        burst = failures[start:end + 1]
        first_fail = burst[0][0]
        last_fail = burst[-1][0]

        # A success counts from the moment the burst is flagged (also while it
        # is still going on) until WINDOW after the last failure.
        flagged_at = burst[THRESHOLD - 1][0]
        success = any(flagged_at <= when <= last_fail + WINDOW
                      for when, user in data["Accepted"])

        findings.append({
            "ip": ip,
            "users": ";".join(sorted({user for when, user in burst})),
            "failures": len(burst),
            "first_failure": first_fail.isoformat(),
            "last_failure": last_fail.isoformat(),
            "success_after": success,
            "rule": "Success after flagged failures" if success else "Repeated failed logins",
            "severity": "HIGH" if success else "MEDIUM",
        })

# Screen summary
if not findings:
    print("No suspicious login activity found.")
for f in findings:
    print(f"[{f['severity']}] {f['ip']} - {f['failures']} failed logins "
          f"({f['first_failure']} to {f['last_failure']}), "
          f"users: {f['users']}, success after: {f['success_after']}")

# CSV report
with open("report.csv", "w", newline="") as csv_file:
    writer = csv.DictWriter(csv_file, fieldnames=[
        "ip", "users", "failures", "first_failure",
        "last_failure", "success_after", "rule", "severity"
    ])
    writer.writeheader()
    writer.writerows(findings)

print(f"\nReport written to report.csv ({len(findings)} finding(s)).")