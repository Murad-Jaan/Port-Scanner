#!/usr/bin/env python3
"""
port_scanner.py - A cybersecurity practice port scanner
Features: TCP connect scan, banner grabbing, service detection, multithreading
Usage: python3 port_scanner.py <target> [options]
"""

import socket
import threading
import argparse
import sys
import time
from datetime import datetime
from queue import Queue

# ─────────────────────────────────────────────
# Common port → service name mapping
# ─────────────────────────────────────────────
COMMON_SERVICES = {
    21: "FTP",        22: "SSH",       23: "Telnet",
    25: "SMTP",       53: "DNS",       67: "DHCP",
    68: "DHCP",       69: "TFTP",      80: "HTTP",
    110: "POP3",      119: "NNTP",     123: "NTP",
    135: "MSRPC",     139: "NetBIOS",  143: "IMAP",
    161: "SNMP",      194: "IRC",      389: "LDAP",
    443: "HTTPS",     445: "SMB",      465: "SMTPS",
    514: "Syslog",    587: "SMTP",     636: "LDAPS",
    993: "IMAPS",     995: "POP3S",    1433: "MSSQL",
    1521: "Oracle",   3306: "MySQL",   3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC",   6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

# ─────────────────────────────────────────────
# ANSI colours
# ─────────────────────────────────────────────
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"
DIM    = "\033[2m"

lock = threading.Lock()
open_ports: list[dict] = []


def print_banner():
    banner = f"""
{CYAN}{BOLD}
 ██████╗  ██████╗ ██████╗ ████████╗    ███████╗ ██████╗ █████╗ ███╗   ██╗
 ██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝    ██╔════╝██╔════╝██╔══██╗████╗  ██║
 ██████╔╝██║   ██║██████╔╝   ██║       ███████╗██║     ███████║██╔██╗ ██║
 ██╔═══╝ ██║   ██║██╔══██╗   ██║       ╚════██║██║     ██╔══██║██║╚██╗██║
 ██║     ╚██████╔╝██║  ██║   ██║       ███████║╚██████╗██║  ██║██║ ╚████║
 ╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝       ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
{RESET}{DIM}                        Cybersecurity Practice Tool{RESET}
{DIM}        ⚠  Scan only targets you own or have written permission to test  ⚠{RESET}
"""
    print(banner)


def resolve_target(target: str) -> str:
    """Resolve hostname to IP address."""
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        print(f"{RED}[!] Could not resolve host: {target}{RESET}")
        sys.exit(1)


def grab_banner(ip: str, port: int, timeout: float) -> str:
    """Try to grab a banner from an open port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            # Send HTTP HEAD for web ports, generic probe otherwise
            if port in (80, 8080, 8000):
                s.send(b"HEAD / HTTP/1.0\r\n\r\n")
            elif port in (443, 8443):
                return "(SSL/TLS – use openssl for banner)"
            else:
                s.send(b"\r\n")
            banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
            # Return first non-empty line
            for line in banner.splitlines():
                line = line.strip()
                if line:
                    return line[:120]
    except Exception:
        pass
    return ""


def scan_port(ip: str, port: int, timeout: float, grab: bool):
    """Attempt a TCP connect to ip:port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            if result == 0:
                service = COMMON_SERVICES.get(port, "Unknown")
                banner = grab_banner(ip, port, timeout) if grab else ""
                with lock:
                    open_ports.append({"port": port, "service": service, "banner": banner})
                    banner_str = f"  {DIM}{banner}{RESET}" if banner else ""
                    print(f"  {GREEN}[+]{RESET} {BOLD}{port:<6}{RESET}  {CYAN}{service:<14}{RESET}{banner_str}")
    except socket.error:
        pass


def worker(ip: str, queue: Queue, timeout: float, grab: bool):
    while not queue.empty():
        port = queue.get()
        scan_port(ip, port, timeout, grab)
        queue.task_done()


def build_port_list(port_arg: str) -> list[int]:
    """Parse port range/list string into a sorted list of ints."""
    ports = set()
    for part in port_arg.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def main():
    print_banner()

    parser = argparse.ArgumentParser(
        description="TCP Port Scanner – cybersecurity practice tool",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("target", help="Target IP address or hostname")
    parser.add_argument(
        "-p", "--ports",
        default="1-1024",
        help="Port range or list  (default: 1-1024)\n"
             "Examples:  -p 80,443,8080\n"
             "           -p 1-65535\n"
             "           -p 22,80,100-200",
    )
    parser.add_argument(
        "-t", "--threads",
        type=int, default=100,
        help="Number of threads  (default: 100)",
    )
    parser.add_argument(
        "--timeout",
        type=float, default=1.0,
        help="Connection timeout in seconds  (default: 1.0)",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Skip banner grabbing",
    )
    parser.add_argument(
        "-o", "--output",
        metavar="FILE",
        help="Save results to a text file",
    )
    args = parser.parse_args()

    # ── Resolve target ──────────────────────────────────────────
    ip = resolve_target(args.target)
    ports = build_port_list(args.ports)
    grab = not args.no_banner

    print(f"  {BOLD}Target   :{RESET} {args.target}  ({ip})")
    print(f"  {BOLD}Ports    :{RESET} {len(ports)} ports  [{args.ports}]")
    print(f"  {BOLD}Threads  :{RESET} {args.threads}")
    print(f"  {BOLD}Timeout  :{RESET} {args.timeout}s")
    print(f"  {BOLD}Banners  :{RESET} {'yes' if grab else 'no'}")
    print(f"  {BOLD}Started  :{RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()
    print(f"  {'PORT':<6}  {'SERVICE':<14}  BANNER")
    print(f"  {'─'*6}  {'─'*14}  {'─'*50}")

    # ── Fill queue and launch threads ───────────────────────────
    q: Queue = Queue()
    for p in ports:
        q.put(p)

    start = time.time()
    threads = []
    num_threads = min(args.threads, len(ports))
    for _ in range(num_threads):
        t = threading.Thread(target=worker, args=(ip, q, args.timeout, grab), daemon=True)
        t.start()
        threads.append(t)

    q.join()
    elapsed = time.time() - start

    # ── Summary ─────────────────────────────────────────────────
    print()
    print(f"  {'─'*60}")
    print(f"  {BOLD}Scan complete.{RESET}  {len(open_ports)} open port(s) found in {elapsed:.2f}s")

    if not open_ports:
        print(f"  {YELLOW}No open ports detected in the given range.{RESET}")

    # ── Optional file output ─────────────────────────────────────
    if args.output:
        with open(args.output, "w") as f:
            f.write(f"Port Scan Results\n")
            f.write(f"Target  : {args.target} ({ip})\n")
            f.write(f"Ports   : {args.ports}\n")
            f.write(f"Date    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Elapsed : {elapsed:.2f}s\n\n")
            f.write(f"{'PORT':<6}  {'SERVICE':<14}  BANNER\n")
            f.write(f"{'─'*6}  {'─'*14}  {'─'*50}\n")
            for entry in sorted(open_ports, key=lambda x: x["port"]):
                f.write(f"{entry['port']:<6}  {entry['service']:<14}  {entry['banner']}\n")
        print(f"\n  {GREEN}[✓]{RESET} Results saved to: {args.output}")

    print()


if __name__ == "__main__":
    main()
