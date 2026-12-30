# Login Log Analyser

A Python tool that reads SSH authentication logs and flags repeated failed logins.

## Features

- Reads successful and failed SSH logins (password or key).
- Flags an IP address with repeated failures within a time window (MEDIUM). The default is 5 failures in 10 minutes.
- Raises the severity to HIGH if that IP then logs in successfully.
- Lets you choose the log file, threshold and time window from the command line.
- Works out the missing year, including logs that cross from December into January.
- Prints a summary and saves the findings to `report.csv`.
- Includes automated tests.

## Requirements

Python 3. No extra packages are needed.

## How to run

In the project folder:

```bash
py log_parser.py
```

With your own settings:

```bash
py log_parser.py auth.log --threshold 3 --window 5
```

To see all options:

```bash
py log_parser.py --help
```

## How to test

```bash
py -m unittest
```

On Linux or macOS, use `python3` instead of `py`.

## Example output

```text
[HIGH] 192.0.2.10 - 5 failed logins (2026-12-28T10:00:01 to 2026-12-28T10:03:20), users: admin;guest;root, success after: True
[MEDIUM] 198.51.100.99 - 5 failed logins (2026-12-31T23:58:00 to 2027-01-01T00:01:20), users: root, success after: False

Report written to report.csv (2 finding(s)).
```

The years shown depend on the date the tool is run.

## Limitations

- Supports only traditional timestamps (for example `Dec 28 10:00:01`).
- Assumes log entries are in time order and cover less than a year.
- Slow attacks, or attacks spread across many IP addresses, can be missed.

## Future improvements

- ISO 8601 timestamps.
- Counts of unrelated and broken log lines.

The sample log is made up for learning purposes.