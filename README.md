

\# Login Log Analyser



A Python-based cybersecurity tool that analyses SSH authentication logs to identify repeated failed login attempts and potential brute-force activity.



\## Features



\- Parses SSH authentication log entries.

\- Extracts usernames, source IP addresses and login timestamps.

\- Identifies successful and failed password login attempts.

\- Detects repeated failed login attempts using a sliding time window.

\- Generates an alert when an IP address reaches the configured failure threshold.



\## Technologies Used



\- Python 3

\- Regular expressions (`re`)

\- Datetime

\- Collections (`defaultdict` and `deque`)



\## How It Works



The analyser reads an authentication log file and extracts relevant login information. Failed login attempts are grouped by source IP address and tracked within a rolling 10-minute window.



When an IP address reaches five failed login attempts within that window, the script generates an alert.



\## How to Run



1\. Clone this repository:



```bash

git clone https://github.com/YOUR-USERNAME/login-log-analyser.git

```



2\. Navigate to the project directory:



```bash

cd login-log-analyser

```



3\. Run the Python script:



```bash

python log\_parser.py

```



The script uses the included `auth.log` sample file.



\## Example Output



```text

192.0.2.10 - 5 failed logins within 0:10:00

```



\## Future Improvements



\- Add alerts for successful logins following repeated failures.

\- Support additional authentication log formats.

\- Export alerts to CSV.

\- Add automated tests.

\- Allow users to configure detection thresholds through command-line arguments.



\## Disclaimer



The included log file contains synthetic authentication data for educational and cybersecurity practice purposes.



