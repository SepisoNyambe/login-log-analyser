# Login Log Analyser

A Python tool that reads SSH authentication logs and flags repeated failed logins.

## Features

- Reads successful and failed SSH logins (password or key).
- Flags an IP address with 5 or more failures within 10 minutes (MEDIUM).
- Raises the severity to HIGH if that IP then logs in successfully.
- Prints a summary and saves the findings to `report.csv`.

## Requirements

Python 3. No extra packages are needed.

## How to run

In the project folder:

```bash
py log_parser.py
```

On Linux or macOS, use `python3 log_parser.py`.

## Example output

```text
[HIGH] 192.0.2.10 - 5 failed logins (2026-12-28T10:00:01 to 2026-12-28T10:03:20), users: admin;guest;root, success after: True

Report written to report.csv (1 finding(s)).
```

## Limitations

- Supports only traditional timestamps (for example `Dec 28 10:00:01`).
- The year is fixed at 2026 in the code.
- Slow attacks, or attacks spread across many IP addresses, can be missed.

## Future improvements

- ISO 8601 timestamps and year rollover.
- Command-line options for the file name, threshold and time window.
- Automated tests.

The sample log is made up for learning purposes.