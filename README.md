# SSH Brute-Force Detection with Splunk Alerts

A hands-on SOC-style lab where I simulated an SSH brute-force attack against a Linux host and built detection content in Splunk to catch it — including a correlation search, a real-time alert, and a monitoring dashboard.

## Objective

Simulate a real-world SSH brute-force attack, ingest the resulting authentication logs into Splunk, and build detection logic that:
- Identifies repeated failed SSH login attempts from a single source
- Triggers an alert when a defined threshold is crossed
- Visualizes attack activity (source IPs, targeted usernames, timeline, and any successful compromises) on a dashboard

## Environment / Tools Used

| Component        | Details |
|-------------------|---------|
| Attacker machine   | Kali Linux |
| Attack tool        | THC-Hydra |
| Target service     | OpenSSH (`sshd`) |
| Log source         | `/var/log/auth.log` |
| SIEM               | Splunk Enterprise |
| Sourcetype         | `linux_secure` |
| Index              | `main` |

## 1. Simulating the Attack

Used Hydra to brute-force SSH credentials against the local target with a small password list:

```bash
hydra -l testuser -p passwords.txt ssh://127.0.0.1 -t 4 -V
```

Hydra cycled through candidate passwords and eventually recovered a valid one (`shravani224`), confirming the attack simulation worked end-to-end (failed attempts *and* an eventual success), which is important for testing both detection and true-positive validation.

![Hydra SSH brute-force attack](screenshots/01-hydra-ssh-brute-force-attack.png)

## 2. Ingesting & Searching the Logs

With the target's `auth.log` feeding into Splunk under `index=main`, `sourcetype=linux_secure`, I searched for failed authentication events:

```spl
index=main sourcetype=linux_secure "Failed password"
```

This surfaced 40 matching events within the attack window, each showing the `sshd` failed-password log line, source IP, and port.

![Splunk search for failed password events](screenshots/02-splunk-search-failed-password-events.png)

![Splunk event detail view](screenshots/03-splunk-event-details.png)

## 3. Building the Correlation Search

Raw failed-login events aren't an alert by themselves — the detection logic needs to group attempts by source and apply a threshold. I used `rex` to pull the username, source IP, and port out of the raw event, then aggregated with `stats`:

```spl
index=main sourcetype=linux_secure "Failed password" earliest=-30m
| rex field=_raw "Failed password for (invalid user )?(?<user>\S+) from (?<src_ip>\S+) port (?<src_port>\d+)"
| stats count as failed_attempts, values(user) as usernames_tried, earliest(_time) as first_seen, latest(_time) as last_seen by src_ip
| where failed_attempts > 3
```

Any source IP with more than 3 failed SSH attempts inside a rolling 30-minute window is flagged as a brute-force candidate.

![Correlation search with failed-attempt threshold](screenshots/04-correlation-search-threshold.png)

## 4. Alerting

The correlation search above was saved as a scheduled alert (**"SSH brute force search"**), configured with a **Medium** severity. When the threshold condition is met, it fires and shows up under Splunk's Triggered Alerts.

![Triggered alert in Splunk](screenshots/05-triggered-alert.png)

## 5. Monitoring Dashboard

To give the SOC a single pane of glass for this threat, I built an **SSH Brute Force Monitoring** dashboard with the following panels:

- **Top Attacking IPs** — which source IPs are generating the most failed attempts
- **Failed SSH Attempts Over Time** — a timeline view to spot bursts of activity
- **Most Targeted Usernames** — which accounts (e.g. `root`, `testuser`) are being targeted most
- **Brute-Force Attempts That Succeeded** — cross-references failed attempts against any eventual successful login, to flag confirmed compromises

![Dashboard: top attackers and timeline](screenshots/06-dashboard-top-attackers-timeline.png)

![Dashboard: targeted usernames and successful logins](screenshots/07-dashboard-usernames-successful-logins.png)

In this lab run, `127.0.0.1` generated 36 failed attempts against `testuser` before successfully authenticating 5 times — exactly the kind of pattern this detection is designed to catch and surface quickly.

## Key Takeaways

- Failed SSH logins alone are noisy; grouping by source IP with a count threshold turns raw logs into an actionable signal.
- A 30-minute rolling window with a `count > 3` threshold is a simple, tunable starting point — real environments would tune this based on baseline traffic and false-positive rate.
- Pairing the alert with a dashboard (not just an email/notification) gives analysts context — attacker IP, targeted accounts, and whether any attempt actually succeeded — without needing to re-run searches during triage.

## Possible Next Steps

- Add GeoIP enrichment on `src_ip` to flag brute-force attempts originating from unexpected countries
- Tune the threshold/window using a baseline of normal failed-login volume
- Add an automated response (e.g. block the source IP via a SOAR playbook) when `successful_logins > 0` follows a brute-force pattern

---

*Lab environment: Kali Linux (attacker) + Splunk Enterprise (SIEM), local loopback SSH target.*
