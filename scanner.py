
import socket
import csv
import os
import argparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

TIMEOUT = 0.5
MAX_WORKERS = 50

COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    5432: "PostgreSQL",
    8000: "HTTP",
    8080: "HTTP-Proxy"

}

def scan_port(target, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(TIMEOUT)
            result = sock.connect_ex((target, port))

            if result == 0:
                service = COMMON_SERVICES.get(port, "Unknown")
                return port, "OPEN", service

    except OSError:
        pass

    return port, "CLOSED/FILTERED", "Unknown"


def save_reports(target, results):
    os.makedirs("reports", exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    txt_file = f"reports/scan_{timestamp}.txt"
    csv_file = f"reports/scan_{timestamp}.csv"

    with open(txt_file, "w") as file:
        file.write("PYTHON PORT SCANNER V2.0\n")
        file.write(f"Target: {target}\n")
        file.write(f"Date: {datetime.now()}\n\n")

        for port, status, service in results:
            file.write(f"{port} | {status} | {service}\n")

    with open(csv_file, "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["Port", "Status", "Service"])
        writer.writerows(results)

    print(f"\nTXT report saved: {txt_file}")
    print(f"CSV report saved: {csv_file}")


def main():
    parser = argparse.ArgumentParser(
        description="Python Port Scanner v2.0"
    )
    parser.add_argument("target", help="Authorized target IP or hostname")
    parser.add_argument("--start", type=int, default=1)
    parser.add_argument("--end", type=int, default=1024)

    args = parser.parse_args()

    if not (1 <= args.start <= args.end <= 65535):
        parser.error("Ports must be between 1 and 65535, with start <= end.")

    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        parser.error("Could not resolve target hostname.")

    print("=" * 45)
    print(" PYTHON PORT SCANNER v2.0")
    print("=" * 45)
    print("Target:", args.target, "(", target_ip, ")")
    print(f"Port range: {args.start}-{args.end}")
    print("Start time:", datetime.now())
    print("\nScanning...")

    results = []

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = [
            executor.submit(scan_port, target_ip, port)
            for port in range(args.start, args.end + 1)
        ]

        for future in as_completed(futures):
            result = future.result()
            results.append(result)

            port, status, service = result
            if status == "OPEN":
                print(f"[OPEN] Port {port} - {service}")

    results.sort(key=lambda item: item[0])

    open_count = sum(1 for item in results if item[1] == "OPEN")

    print("\nScan completed!")
    print("Total ports scanned:", len(results))
    print("Open ports found:", open_count)

    save_reports(args.target, results)


if __name__ == "__main__":
    main()



