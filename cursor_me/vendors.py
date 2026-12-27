"""Curated MAC OUI vendor lookup & randomized/private MAC detection."""

from __future__ import annotations

import re

_MAC_HEX_RE = re.compile(r"[^0-9A-Fa-f]")

# Selected popular consumer, networking, PC, mobile, and IoT OUIs (first 3 bytes).
OUI_VENDORS: dict[str, str] = {
    # Networking / Routers
    "00:14:BF": "Linksys",
    "00:18:F8": "Linksys",
    "00:1A:70": "Linksys",
    "C0:56:27": "Linksys",
    "00:1B:2F": "Netgear",
    "00:1E:2A": "Netgear",
    "20:4E:7F": "Netgear",
    "A0:63:91": "Netgear",
    "C0:FF:D4": "Netgear",
    "14:CC:20": "TP-Link",
    "18:D6:C7": "TP-Link",
    "30:B5:C2": "TP-Link",
    "50:C7:BF": "TP-Link",
    "60:E3:27": "TP-Link",
    "70:4F:57": "TP-Link",
    "98:DA:C4": "TP-Link",
    "B0:BE:76": "TP-Link",
    "C0:06:C3": "TP-Link",
    "D8:07:B6": "TP-Link",
    "E4:FA:C4": "TP-Link",
    "F4:F2:6D": "TP-Link",
    "04:D4:C4": "ASUS",
    "08:60:6E": "ASUS",
    "1C:87:2C": "ASUS",
    "2C:FD:A1": "ASUS",
    "50:46:5D": "ASUS",
    "AC:22:0B": "ASUS",
    "F0:2F:74": "ASUS",
    "00:1E:58": "D-Link",
    "1C:7E:E5": "D-Link",
    "28:10:7B": "D-Link",
    "F0:7D:68": "D-Link",
    "00:0C:42": "MikroTik",
    "4C:5E:0C": "MikroTik",
    "64:D1:54": "MikroTik",
    "B8:69:F4": "MikroTik",
    "04:18:D6": "Ubiquiti",
    "24:5A:4C": "Ubiquiti",
    "44:D9:E7": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "80:2A:A8": "Ubiquiti",
    "DC:9F:DB": "Ubiquiti",
    "F0:9F:C2": "Ubiquiti",
    "00:00:0C": "Cisco",
    "00:1B:D5": "Cisco",
    "58:AC:78": "Cisco",
    "B0:7D:47": "Cisco",
    "C8:9C:1D": "Cisco",
    "00:E0:4C": "Realtek",
    "10:FE:ED": "TP-Link",
    "54:AF:97": "TP-Link",
    "AC:84:C6": "TP-Link",
    "74:DA:38": "Edimax",
    "B8:3A:08": "Tenda",
    "C8:3A:35": "Tenda",
    "D8:32:14": "Tenda",
    "00:25:9C": "Cisco-Linksys",
    "00:1A:2B": "Nokia/Jio",
    "40:4A:03": "ZyXEL",
    "E8:65:D4": "Tenda",
    "28:EE:52": "TP-Link",
    "34:96:72": "TP-Link",
    "78:44:76": "Zioncom/Totolink",
    "B4:2E:99": "Gigabyte",
    "A4:2B:B0": "TP-Link",
    # Apple
    "00:1C:B3": "Apple",
    "00:25:00": "Apple",
    "14:7D:DA": "Apple",
    "28:CF:E9": "Apple",
    "3C:15:C2": "Apple",
    "40:A6:D9": "Apple",
    "58:B0:35": "Apple",
    "68:5B:35": "Apple",
    "7C:D1:C3": "Apple",
    "88:66:5A": "Apple",
    "90:B2:1F": "Apple",
    "A4:5E:60": "Apple",
    "AC:BC:32": "Apple",
    "BC:52:B7": "Apple",
    "D0:03:4B": "Apple",
    "F0:18:98": "Apple",
    "F8:FF:C2": "Apple",
    # Intel / PCs / NICs
    "00:1B:21": "Intel",
    "00:21:6A": "Intel",
    "18:5E:0F": "Intel",
    "34:13:E8": "Intel",
    "48:51:B7": "Intel",
    "5C:51:4F": "Intel",
    "64:80:99": "Intel",
    "7C:7A:91": "Intel",
    "80:86:F2": "Intel",
    "A0:A8:CD": "Intel",
    "B4:6B:FC": "Intel",
    "DC:53:60": "Intel",
    "E0:D5:5E": "Gigabyte",
    "E0:E2:58": "Intel/Realtek NIC",
    "30:C5:99": "Realtek/PC NIC",
    "00:14:22": "Dell",
    "18:A9:9B": "Dell",
    "54:9F:35": "Dell",
    "B8:AC:6F": "Dell",
    "D4:BE:D9": "Dell",
    "00:1E:0B": "HP",
    "3C:D9:2B": "HP",
    "70:5A:0F": "HP",
    "B4:B5:2F": "HP",
    "D8:9D:67": "HP",
    "00:21:CC": "Lenovo",
    "28:D2:44": "Lenovo",
    "54:EE:75": "Lenovo",
    "98:FA:9B": "Lenovo",
    "E8:6A:64": "Lenovo",
    "00:0D:3A": "Microsoft",
    "00:15:5D": "Microsoft Hyper-V",
    "28:18:78": "Microsoft",
    "7C:1E:52": "Microsoft",
    # Phones / Tablets
    "00:12:FB": "Samsung",
    "08:EC:A9": "Samsung",
    "24:4B:03": "Samsung",
    "34:23:BA": "Samsung",
    "50:01:BB": "Samsung",
    "64:B3:10": "Samsung",
    "88:32:9B": "Samsung",
    "A8:06:00": "Samsung",
    "BC:14:85": "Samsung",
    "D0:22:BE": "Samsung",
    "E4:58:E7": "Samsung",
    "F4:42:8F": "Samsung",
    "04:CF:8C": "Xiaomi",
    "14:F6:5A": "Xiaomi",
    "28:6C:07": "Xiaomi",
    "34:CE:00": "Xiaomi",
    "50:EC:50": "Xiaomi",
    "64:09:80": "Xiaomi",
    "7C:1D:D9": "Xiaomi",
    "9C:99:A0": "Xiaomi",
    "F4:8E:38": "Xiaomi",
    "64:A2:F9": "OnePlus",
    "94:65:2D": "OnePlus",
    "C0:EE:FB": "OnePlus",
    "00:1E:10": "Huawei",
    "28:31:52": "Huawei",
    "48:46:FB": "Huawei",
    "70:72:3C": "Huawei",
    "E0:24:7F": "Huawei",
    "40:4E:36": "HTC",
    "00:1A:11": "Google",
    "3C:5A:B4": "Google",
    "54:60:09": "Google",
    "94:EB:2C": "Google",
    "F4:F5:D8": "Google",
    "A4:77:33": "Google Nest",
    "18:B4:30": "Google Nest",
    # IoT / Consoles / Media / VMs
    "00:17:88": "Philips Hue",
    "EC:B5:FA": "Philips Hue",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "28:CD:C1": "Raspberry Pi",
    "24:0A:C4": "Espressif (ESP)",
    "30:AE:A4": "Espressif (ESP)",
    "7C:9E:BD": "Espressif (ESP)",
    "84:CC:A8": "Espressif (ESP)",
    "A4:CF:12": "Espressif (ESP)",
    "CC:50:E3": "Espressif (ESP)",
    "10:CE:A9": "Tuya Smart",
    "68:57:2D": "Tuya Smart",
    "D8:F1:5B": "Tuya Smart",
    "0C:47:C9": "Amazon",
    "40:B4:CD": "Amazon Echo",
    "68:54:FD": "Amazon",
    "74:C2:46": "Amazon",
    "84:D6:D0": "Amazon",
    "FC:65:DE": "Amazon",
    "00:0D:4B": "Roku",
    "B8:3E:59": "Roku",
    "00:0E:58": "Sonos",
    "5C:AA:FD": "Sonos",
    "00:04:20": "Logitech",
    "00:13:A9": "Sony",
    "00:1D:0D": "Sony",
    "78:C8:81": "Sony PlayStation",
    "F8:46:1C": "Sony PlayStation",
    "00:17:AB": "Nintendo",
    "7C:BB:8A": "Nintendo",
    "98:B6:E9": "Nintendo",
    "00:11:32": "Synology",
    "00:05:69": "VMware",
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM",
}


def normalize_mac(mac: str) -> str:
    """Normalize a MAC string to uppercase AA:BB:CC:DD:EE:FF format."""
    cleaned = _MAC_HEX_RE.sub("", mac or "").upper()
    if len(cleaned) != 12:
        return (mac or "").strip().upper()
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def is_broadcast_or_multicast_mac(mac: str) -> bool:
    """Return True for broadcast/multicast/empty MACs that aren't real hosts."""
    norm = normalize_mac(mac)
    if len(norm) != 17:
        return True
    if norm in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
        return True
    first_octet = int(norm[:2], 16)
    return (first_octet & 0x01) == 1


def is_randomized_mac(mac: str) -> bool:
    """Return True when the locally-administered unicast bit (bit 1 of octet 0) is set."""
    norm = normalize_mac(mac)
    if len(norm) != 17:
        return False
    first_octet = int(norm[:2], 16)
    is_unicast = (first_octet & 0x01) == 0
    is_local = (first_octet & 0x02) != 0
    return is_unicast and is_local


def lookup_vendor(mac: str) -> str:
    """Look up a friendly vendor name from a MAC address."""
    norm = normalize_mac(mac)
    if len(norm) != 17:
        return "Unknown"
    oui = norm[:8]
    if oui in OUI_VENDORS:
        return OUI_VENDORS[oui]
    if is_randomized_mac(norm):
        return "Private/Randomized MAC"
    return "Unknown Vendor"
