"""Network interface detection and readiness inspection via Scapy and Npcap."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class NetworkInterfaceInfo:
    """Represents a detectable local network adapter for packet capture."""

    name: str
    description: str
    network_name: str
    ip_addresses: tuple[str, ...] = field(default_factory=tuple)
    mac: str = ""
    adapter_type: str = "Other"

    @property
    def primary_ip(self) -> str:
        """Return a preferred IPv4 address if present, otherwise first IP or empty string."""
        for addr in self.ip_addresses:
            if "." in addr and not addr.startswith("169.254."):
                return addr
        for addr in self.ip_addresses:
            if "." in addr:
                return addr
        return self.ip_addresses[0] if self.ip_addresses else ""

    @property
    def display_label(self) -> str:
        """Human-readable label for dropdown selection."""
        ip_part = f" [{self.primary_ip}]" if self.primary_ip else ""
        desc_part = f" — {self.description}" if self.description and self.description != self.name else ""
        return f"{self.name}{desc_part}{ip_part}"


def classify_adapter_type(name: str, description: str) -> str:
    """Classify adapter category from its friendly name and hardware description."""
    text = f"{name} {description}".lower()
    if "loopback" in text:
        return "Loopback"
    if any(k in text for k in ("wi-fi", "wifi", "wireless", "wlan", "802.11")):
        return "Wi-Fi"
    if any(k in text for k in ("bluetooth", "personal area network")):
        return "Bluetooth"
    if any(k in text for k in ("tailscale", "openvpn", "tap-windows", "tunnel", "vpn", "wireguard")):
        return "Tunnel / VPN"
    if any(k in text for k in ("ethernet", "gbe", "gigabit", "realtek", "intel", "pci")):
        return "Ethernet"
    return "Other"


def _adapter_sort_key(info: NetworkInterfaceInfo) -> tuple[int, str]:
    """Order practical adapters (Wi-Fi, Ethernet) before virtual/loopback adapters."""
    priority = {
        "Wi-Fi": 0,
        "Ethernet": 1,
        "Tunnel / VPN": 2,
        "Loopback": 3,
        "Bluetooth": 4,
        "Other": 5,
    }
    has_non_apipa = 0 if (info.primary_ip and not info.primary_ip.startswith("169.254.")) else 1
    return (priority.get(info.adapter_type, 5), has_non_apipa, info.name.lower())


def _extract_ip_list(raw_ips: object, single_ip: object = "") -> list[str]:
    """Extract IPv4/IPv6 strings from Scapy's Mapping-based or sequence-based ips field."""
    ips: list[str] = []

    def _add(val: object) -> None:
        s = str(val or "").strip()
        if s and s not in ips:
            ips.append(s)

    _add(single_ip)

    if isinstance(raw_ips, Mapping):
        # Prefer IPv4 (key 4) before IPv6 (key 6) and any other keys
        for family in (4, 6):
            for addr in raw_ips.get(family, ()):
                _add(addr)
        for family, addrs in raw_ips.items():
            if family not in (4, 6) and isinstance(addrs, (list, tuple, set)):
                for addr in addrs:
                    _add(addr)
    elif isinstance(raw_ips, (list, tuple, set)):
        for addr in raw_ips:
            _add(addr)

    return ips


class InterfaceManager:
    """Discovers available network interfaces and checks Npcap capture readiness."""

    def check_capture_readiness(self) -> tuple[bool, str]:
        """Verify Scapy and Npcap availability for live packet capture."""
        npcap_dir = Path(r"C:\Windows\System32\Npcap")
        try:
            from scapy.all import conf  # type: ignore import-untyped
        except Exception as exc:
            return False, f"Scapy could not be loaded: {exc}"

        if not getattr(conf, "use_pcap", False):
            if not npcap_dir.exists():
                return (
                    False,
                    "Npcap driver was not found at C:\\Windows\\System32\\Npcap. "
                    "Install Npcap (with WinPcap API compatibility optional) to enable live capture.",
                )
            return (
                False,
                "Npcap is present on disk, but Scapy did not enable pcap capture (conf.use_pcap=False). "
                "Try restarting the application or running as Administrator.",
            )

        return True, "Scapy and Npcap are ready for packet capture."

    def list_interfaces(self, refresh: bool = True) -> list[NetworkInterfaceInfo]:
        """Enumerate available capture interfaces using Scapy's conf.ifaces."""
        try:
            from scapy.all import conf  # type: ignore import-untyped

            if refresh:
                conf.ifaces.reload()

            interfaces: list[NetworkInterfaceInfo] = []
            seen_network_names: set[str] = set()

            for iface in conf.ifaces.values():
                network_name = str(getattr(iface, "network_name", "") or "")
                name = str(getattr(iface, "name", "") or network_name or "Unknown")
                description = str(getattr(iface, "description", "") or "")
                mac = str(getattr(iface, "mac", "") or "")

                if not network_name or network_name in seen_network_names:
                    continue
                seen_network_names.add(network_name)

                raw_ips = getattr(iface, "ips", None)
                ips = _extract_ip_list(raw_ips, single_ip=getattr(iface, "ip", ""))

                adapter_type = classify_adapter_type(name, description)
                interfaces.append(
                    NetworkInterfaceInfo(
                        name=name,
                        description=description,
                        network_name=network_name,
                        ip_addresses=tuple(ips),
                        mac=mac,
                        adapter_type=adapter_type,
                    )
                )

            interfaces.sort(key=_adapter_sort_key)
            logger.info("Detected %d capture interface(s).", len(interfaces))
            return interfaces
        except Exception:
            logger.exception("Failed to enumerate network interfaces.")
            return []
