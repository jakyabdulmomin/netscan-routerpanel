#!/usr/bin/env python3
"""TCP connect scanner: inclusive IPv4 range + ports, threaded, stdlib only.

scan_range("10.120.100.1", "10.120.102.255", ports=(80, 8080)) -> connected list.
Scans only networks you own / are authorized to test. No root needed.
"""
import ipaddress
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

MAX_ATTEMPTS = 200000

__all__ = ["scan_range"]


def _ip_to_int(ip: str) -> int:
    return int(ipaddress.IPv4Address(ip))


def scan_range(start_ip: str, stop_ip: str, ports=(80, 8080),
               timeout: float = 1.0, max_workers: int = 100) -> list[dict]:
    """Scan every IPv4 address in [start_ip, stop_ip] on each port.

    Returns sorted list of {"ip", "port", "url"} for connectable hosts.
    Raises ValueError on invalid IPs, reversed range, bad ports, or huge range.
    """
    try:
        start = ipaddress.IPv4Address(str(start_ip).strip())
        stop = ipaddress.IPv4Address(str(stop_ip).strip())
    except Exception as e:
        raise ValueError(f"invalid IPv4 address: {e}") from e
    if int(start) > int(stop):
        raise ValueError("start_ip must be <= stop_ip")

    try:
        ports = [int(p) for p in ports]
    except Exception as e:
        raise ValueError(f"invalid ports: {e}") from e
    if not ports:
        raise ValueError("no ports given")
    for p in ports:
        if not 1 <= p <= 65535:
            raise ValueError(f"invalid port {p}")

    n_ips = int(stop) - int(start) + 1
    if n_ips * len(ports) > MAX_ATTEMPTS:
        raise ValueError(f"range too large: {n_ips} IPs x {len(ports)} ports > {MAX_ATTEMPTS}")

    ips = [str(ipaddress.IPv4Address(i)) for i in range(int(start), int(stop) + 1)]
    attempts = [(ip, p) for ip in ips for p in ports]

    def probe(ip_port):
        ip, port = ip_port
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return {"ip": ip, "port": port, "url": f"http://{ip}:{port}"}
        except OSError:
            return None

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        results = [r for r in ex.map(probe, attempts) if r is not None]

    results.sort(key=lambda r: (_ip_to_int(r["ip"]), r["port"]))
    return results


def main(argv) -> int:
    if len(argv) < 3:
        print("usage: python3 scanner.py START_IP STOP_IP [PORTS_CSV]", file=sys.stderr)
        return 2
    ports = [int(p) for p in argv[3].split(",")] if len(argv) > 3 else [80, 8080]
    for r in scan_range(argv[1], argv[2], ports=ports):
        print(f"{r['ip']}:{r['port']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
