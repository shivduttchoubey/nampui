"""
nmapui.diff
~~~~~~~~~~
Compare two nmap scan results and report what changed:
- New hosts appeared
- Hosts went down
- Ports opened
- Ports closed
- Service versions changed
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional


@dataclass
class PortChange:
    host: str
    port: str
    proto: str
    change: str          # "opened" | "closed" | "version_changed" | "state_changed"
    old_val: str = ""
    new_val: str = ""


@dataclass
class HostChange:
    host: str
    change: str          # "appeared" | "disappeared"


@dataclass
class DiffResult:
    host_changes: List[HostChange] = field(default_factory=list)
    port_changes: List[PortChange] = field(default_factory=list)
    unchanged_hosts: int = 0
    unchanged_ports: int = 0

    @property
    def has_changes(self) -> bool:
        return bool(self.host_changes or self.port_changes)

    @property
    def summary(self) -> str:
        parts = []
        appeared  = sum(1 for h in self.host_changes if h.change == "appeared")
        disappeared = sum(1 for h in self.host_changes if h.change == "disappeared")
        opened    = sum(1 for p in self.port_changes if p.change == "opened")
        closed    = sum(1 for p in self.port_changes if p.change == "closed")
        changed   = sum(1 for p in self.port_changes if p.change in ("version_changed","state_changed"))
        if appeared:   parts.append(f"+{appeared} host{'s' if appeared>1 else ''}")
        if disappeared:parts.append(f"-{disappeared} host{'s' if disappeared>1 else ''}")
        if opened:     parts.append(f"+{opened} port{'s' if opened>1 else ''} opened")
        if closed:     parts.append(f"-{closed} port{'s' if closed>1 else ''} closed")
        if changed:    parts.append(f"~{changed} changed")
        return ", ".join(parts) if parts else "No changes detected"


def _hosts_index(hosts: list) -> Dict[str, dict]:
    """Build {hostname: host_dict} index, normalising IP in parens."""
    idx = {}
    for h in hosts:
        # "hostname (1.2.3.4)" → use both keys
        raw = h["host"]
        idx[raw] = h
        m_ip = __import__("re").search(r"\((\d+\.\d+\.\d+\.\d+)\)", raw)
        if m_ip:
            idx[m_ip.group(1)] = h
            idx[raw.split("(")[0].strip()] = h
    return idx


def _ports_index(host: dict) -> Dict[str, dict]:
    """Build {port/proto: port_dict} index."""
    return {f"{p['port']}/{p['proto']}": p for p in host.get("ports", [])}


def diff_scans(old_hosts: list, new_hosts: list) -> DiffResult:
    result = DiffResult()

    old_idx = _hosts_index(old_hosts)
    new_idx = _hosts_index(new_hosts)

    all_hosts = set(old_idx) | set(new_idx)

    # Avoid double-counting aliased hosts
    seen_old = set()
    seen_new = set()

    for host_key in all_hosts:
        in_old = host_key in old_idx
        in_new = host_key in new_idx

        old_h = old_idx.get(host_key)
        new_h = new_idx.get(host_key)

        # deduplicate
        old_id = id(old_h) if old_h else None
        new_id = id(new_h) if new_h else None
        if old_id and old_id in seen_old:
            continue
        if new_id and new_id in seen_new:
            continue
        if old_id: seen_old.add(old_id)
        if new_id: seen_new.add(new_id)

        if in_old and not in_new:
            result.host_changes.append(HostChange(host=host_key, change="disappeared"))
            continue
        if in_new and not in_old:
            result.host_changes.append(HostChange(host=host_key, change="appeared"))
            # Also log all its ports as "opened"
            for p in new_h.get("ports", []):
                if p["state"] == "open":
                    result.port_changes.append(PortChange(
                        host=new_h["host"], port=p["port"], proto=p["proto"],
                        change="opened", new_val=p.get("service","") + " " + p.get("version","")
                    ))
            continue

        # Host in both — compare ports
        old_ports = _ports_index(old_h)
        new_ports = _ports_index(new_h)
        all_port_keys = set(old_ports) | set(new_ports)

        for pk in all_port_keys:
            op = old_ports.get(pk)
            np = new_ports.get(pk)

            if op and not np:
                result.port_changes.append(PortChange(
                    host=old_h["host"], port=op["port"], proto=op["proto"],
                    change="closed", old_val=op.get("state","")
                ))
            elif np and not op:
                result.port_changes.append(PortChange(
                    host=new_h["host"], port=np["port"], proto=np["proto"],
                    change="opened",
                    new_val=np.get("service","") + " " + np.get("version","")
                ))
            elif op and np:
                old_ver = (op.get("version","") or "").strip()
                new_ver = (np.get("version","") or "").strip()
                old_state = op.get("state","")
                new_state = np.get("state","")

                if old_state != new_state:
                    result.port_changes.append(PortChange(
                        host=new_h["host"], port=np["port"], proto=np["proto"],
                        change="state_changed", old_val=old_state, new_val=new_state
                    ))
                elif old_ver != new_ver and (old_ver or new_ver):
                    result.port_changes.append(PortChange(
                        host=new_h["host"], port=np["port"], proto=np["proto"],
                        change="version_changed", old_val=old_ver, new_val=new_ver
                    ))
                else:
                    result.unchanged_ports += 1

        result.unchanged_hosts += 1

    return result
