"""Enumerate local-only listening TCP services from /proc/net/tcp."""

import os

from privesc_auditor.models import Finding, Severity

INTERNAL_SERVICE_PORTS: dict[int, str] = {
    3306: "MySQL",
    5000: "Flask/Dev HTTP",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "Internal HTTP",
    8080: "Internal HTTP/Proxy",
    9000: "PHP-FPM/Admin",
    27017: "MongoDB",
}


def _decode_ipv4_hex(hex_ip: str) -> str | None:
    """Decode little-endian 8-char hex IPv4 from /proc/net/tcp into dotted-quad."""
    if len(hex_ip) != 8:
        return None
    try:
        octets = [str(int(hex_ip[i : i + 2], 16)) for i in (6, 4, 2, 0)]
        return ".".join(octets)
    except ValueError:
        return None


def parse_proc_net_tcp(content: str) -> list[Finding]:
    """Parse /proc/net/tcp text and report localhost-only listening TCP sockets."""
    findings: list[Finding] = []
    seen_ports: set[int] = set()

    for raw_line in content.splitlines()[1:]:
        parts = raw_line.split()
        if len(parts) < 4:
            continue

        local_addr, state = parts[1], parts[3]
        # State '0A' in /proc/net/tcp means TCP_LISTEN.
        if state != "0A" or ":" not in local_addr:
            continue

        hex_ip, hex_port = local_addr.split(":", 1)
        ip = _decode_ipv4_hex(hex_ip)
        if ip != "127.0.0.1":
            continue

        try:
            port = int(hex_port, 16)
        except ValueError:
            continue

        if port in seen_ports:
            continue
        seen_ports.add(port)

        service_name = INTERNAL_SERVICE_PORTS.get(port)
        if service_name:
            findings.append(
                Finding(
                    check_id="NET-001",
                    title=f"Local-only listening service on 127.0.0.1:{port} ({service_name})",
                    severity=Severity.MEDIUM,
                    mitre_id="T1049",
                    description=(
                        f"A {service_name} service is bound to localhost ({ip}:{port}) and hidden from external scans. "
                        "Internal services often lack authentication or run with elevated privileges."
                    ),
                    evidence=f"bind={ip}:{port}, service={service_name}",
                    remediation=f"Verify authentication and access controls on localhost:{port}.",
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="NET-002",
                    title=f"Localhost listening TCP port: 127.0.0.1:{port}",
                    severity=Severity.INFO,
                    mitre_id="T1049",
                    description="TCP service listening exclusively on localhost.",
                    evidence=f"bind={ip}:{port}",
                    remediation="Confirm this local-only service is expected and properly secured.",
                )
            )

    return findings


def run_network_service_checks(proc_net_tcp_path: str = "/proc/net/tcp") -> list[Finding]:
    """Read /proc/net/tcp and enumerate localhost-bound listening services."""
    if not os.path.isfile(proc_net_tcp_path):
        return []
    try:
        with open(proc_net_tcp_path, "r", encoding="utf-8", errors="replace") as handle:
            return parse_proc_net_tcp(handle.read())
    except OSError:
        return []
