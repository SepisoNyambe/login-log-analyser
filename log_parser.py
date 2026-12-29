import re
from datetime import datetime, timedelta
from collections import defaultdict, deque

PATTERN = re.compile(
    r"^(?P<time>\w{3}\s+\d+\s+\d\d:\d\d:\d\d) .*sshd.*: "
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+)"
)

THRESHOLD = 5
WINDOW = timedelta(minutes=10)

failures = defaultdict(deque)

with open("auth.log") as log_file:
    for line in log_file:
        match = PATTERN.search(line)

        if not match:
            continue

        if match["result"] != "Failed":
            continue

        # Convert the timestamp into a datetime object.
        timestamp = datetime.strptime(
            f"{datetime.now().year} {match['time']}",
            "%Y %b %d %H:%M:%S"
        )

        ip = match["ip"]

        # Remove failures outside the time window.
        while (
            failures[ip]
            and timestamp - failures[ip][0] > WINDOW
        ):
            failures[ip].popleft()

        # Add the current failed attempt.
        failures[ip].append(timestamp)

        # Alert when the threshold is reached.
        if len(failures[ip]) == THRESHOLD:
            print(
                f"ALERT {ip} - {THRESHOLD} failed logins "
                f"within {WINDOW}"
            )