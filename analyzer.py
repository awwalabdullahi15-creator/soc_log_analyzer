from collections import defaultdict
from datetime import datetime

LOG_FILE = "sample_logs.txt"
ALERT_FILE = "alerts.txt"

FAILED_LOGIN_THRESHOLD = 3
FAILED_LOGIN_WINDOW_MINUTES = 5

SCAN_THRESHOLD = 5
SCAN_WINDOW_MINUTES = 1

PRIVILEGED_USERS = {"admin", "root", "administrator"}


def parse_log_line(line):
    parts = [part.strip() for part in line.strip().split(",")]

    if len(parts) != 4:
        return None

    timestamp_str, ip, event, username = parts

    try:
        timestamp = datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None

    return {
        "timestamp": timestamp,
        "ip": ip,
        "event": event,
        "username": username.lower()
    }


def count_events_in_window(timestamps, window_minutes):
    """
    Returns the maximum number of timestamps that occur within the given time window.
    """
    if not timestamps:
        return 0

    timestamps.sort()
    max_count = 0
    left = 0

    for right in range(len(timestamps)):
        while (timestamps[right] - timestamps[left]).total_seconds() > window_minutes * 60:
            left += 1

        current_count = right - left + 1
        max_count = max(max_count, current_count)

    return max_count


def analyze_logs():
    failed_logins_by_ip = defaultdict(list)
    failed_privileged_logins = defaultdict(list)
    all_activity_by_ip = defaultdict(list)

    alerts = []
    total_logs = 0
    total_failed = 0

    try:
        with open(LOG_FILE, "r") as file:
            for line in file:
                log = parse_log_line(line)
                if not log:
                    continue

                total_logs += 1
                ip = log["ip"]
                timestamp = log["timestamp"]
                event = log["event"]
                username = log["username"]

                all_activity_by_ip[ip].append(timestamp)

                if event == "LOGIN_FAIL":
                    total_failed += 1
                    failed_logins_by_ip[ip].append(timestamp)

                    if username in PRIVILEGED_USERS:
                        failed_privileged_logins[ip].append(timestamp)

        # Rule 1: Brute-force / repeated failed login attempts
        for ip, timestamps in failed_logins_by_ip.items():
            max_failures = count_events_in_window(
                timestamps,
                FAILED_LOGIN_WINDOW_MINUTES
            )

            if max_failures > FAILED_LOGIN_THRESHOLD:
                severity = "HIGH" if max_failures >= 5 else "MEDIUM"
                alerts.append(
                    f"[{severity}] Brute-force suspicion: {ip} had "
                    f"{max_failures} failed login attempts within "
                    f"{FAILED_LOGIN_WINDOW_MINUTES} minutes."
                )

        # Rule 2: Failed attempts on privileged accounts
        for ip, timestamps in failed_privileged_logins.items():
            privileged_attempts = count_events_in_window(
                timestamps,
                FAILED_LOGIN_WINDOW_MINUTES
            )

            if privileged_attempts >= 2:
                alerts.append(
                    f"[HIGH] Privileged account targeting: {ip} made "
                    f"{privileged_attempts} failed login attempts against "
                    f"admin/root-level accounts within "
                    f"{FAILED_LOGIN_WINDOW_MINUTES} minutes."
                )

        # Rule 3: Excessive activity / possible scanning
        for ip, timestamps in all_activity_by_ip.items():
            max_requests = count_events_in_window(
                timestamps,
                SCAN_WINDOW_MINUTES
            )

            if max_requests >= SCAN_THRESHOLD:
                alerts.append(
                    f"[MEDIUM] Possible scanning activity: {ip} generated "
                    f"{max_requests} events within {SCAN_WINDOW_MINUTES} minute."
                )

        return alerts, total_logs, total_failed, len(failed_logins_by_ip)

    except FileNotFoundError:
        print(f"Error: {LOG_FILE} not found.")
        return [], 0, 0, 0


def save_alerts(alerts):
    with open(ALERT_FILE, "w") as file:
        file.write("SOC ALERT REPORT\n")
        file.write("=" * 50 + "\n")
        for alert_message in alerts:
            file.write(alert_message + "\n")


def print_summary(total_logs, total_failed, unique_failed_ips, alerts):
    print("\n--- SOC Log Analysis Summary ---")
    print(f"Total log entries analyzed: {total_logs}")
    print(f"Total failed login events: {total_failed}")
    print(f"Unique IPs with failed logins: {unique_failed_ips}")
    print(f"Total alerts generated: {len(alerts)}")


def main():
    alerts, total_logs, total_failed, unique_failed_ips = analyze_logs()

    if alerts:
        print("Suspicious activity found:\n")
        for alert in alerts:
            print(alert)
        save_alerts(alerts)
        print(f"\nAlerts saved to {ALERT_FILE}")
    else:
        print("No suspicious activity detected.")

    print_summary(total_logs, total_failed, unique_failed_ips, alerts)


if __name__ == "__main__":
    main()