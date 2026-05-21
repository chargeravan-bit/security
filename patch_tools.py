"""Run this script once to patch aircrackmcp.py with new security tools."""
import os, re

base = os.path.join(os.path.dirname(__file__), "aircrackmcp.py")
content = open(base, "r", encoding="utf-8").read()

# ── 1. New TOOL definitions to insert before the closing ] of TOOLS ──────────
NEW_TOOL_SCHEMAS = '''    {
        "name": "network_scan",
        "description": "Scan all devices on your own network using nmap. Shows IP, MAC, hostname.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "IP range e.g. 192.168.1.0/24"},
                "scan_type": {"type": "string", "description": "quick or full (default: quick)"}
            },
            "required": ["target"]
        }
    },
    {
        "name": "port_scan",
        "description": "Deep port + service scan on a specific device you own.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "IP address"},
                "ports":  {"type": "string", "description": "Port range e.g. 1-1000 (default 1-65535)"}
            },
            "required": ["target"]
        }
    },
    {
        "name": "detect_rogue_ap",
        "description": "Detect rogue/evil-twin APs near your network using airodump-ng.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface":   {"type": "string",  "description": "Monitor-mode interface"},
                "your_essid":  {"type": "string",  "description": "Your real SSID to compare"},
                "timeout":     {"type": "integer", "description": "Scan seconds (default 30)"}
            },
            "required": ["interface", "your_essid"]
        }
    },
    {
        "name": "packet_sniff",
        "description": "Capture packets on your own interface via tcpdump/tshark.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface":   {"type": "string",  "description": "Network interface"},
                "filter":      {"type": "string",  "description": "BPF filter e.g. port 80"},
                "count":       {"type": "integer", "description": "Packets to capture (default 100)"},
                "output_file": {"type": "string",  "description": "Optional .pcap output path"}
            },
            "required": ["interface"]
        }
    },
    {
        "name": "mac_spoof",
        "description": "Spoof MAC on your own interface to test MAC filtering.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface": {"type": "string", "description": "Interface e.g. wlan0"},
                "new_mac":   {"type": "string", "description": "New MAC or 'random'"}
            },
            "required": ["interface"]
        }
    },
    {
        "name": "wifi_signal_map",
        "description": "Map signal strength of nearby networks using iwlist/airodump-ng.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface": {"type": "string",  "description": "Wireless interface"},
                "timeout":   {"type": "integer", "description": "Seconds (default 20)"}
            },
            "required": ["interface"]
        }
    },
    {
        "name": "check_wifi_security",
        "description": "Audit your own WiFi: encryption type, WPS status, vulnerabilities.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface": {"type": "string",  "description": "Wireless interface"},
                "bssid":     {"type": "string",  "description": "Your router BSSID"},
                "channel":   {"type": "integer", "description": "WiFi channel"}
            },
            "required": ["interface", "bssid", "channel"]
        }
    },
    {
        "name": "pmkid_attack",
        "description": "Capture PMKID from your own WPA2 AP using hcxdumptool (no client needed).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface":   {"type": "string",  "description": "Wireless interface"},
                "bssid":       {"type": "string",  "description": "Your AP BSSID"},
                "output_file": {"type": "string",  "description": "Output capture file"},
                "timeout":     {"type": "integer", "description": "Seconds (default 30)"}
            },
            "required": ["interface", "bssid", "output_file"]
        }
    },
    {
        "name": "generate_wordlist",
        "description": "Generate a custom wordlist using crunch to test your own password strength.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "min_len":     {"type": "integer", "description": "Minimum password length"},
                "max_len":     {"type": "integer", "description": "Maximum password length"},
                "charset":     {"type": "string",  "description": "Characters to use e.g. abc123"},
                "output_file": {"type": "string",  "description": "Output wordlist file"},
                "pattern":     {"type": "string",  "description": "Optional pattern e.g. Home@@@@"}
            },
            "required": ["min_len", "max_len", "charset", "output_file"]
        }
    },
'''

# ── 2. New handler functions ──────────────────────────────────────────────────
NEW_HANDLERS = '''
# ---------------------------------------------------------------------------
# Extended Handlers — Network Security & Advanced Testing
# (For use on your OWN devices/network only)
# ---------------------------------------------------------------------------
import shutil as _shutil


def handle_network_scan(args: dict) -> dict:
    target = args["target"]
    scan_type = args.get("scan_type", "quick")
    flags = ["-T4", "-F"] if scan_type == "quick" else ["-T4", "-A", "-p-"]
    if not _shutil.which("nmap"):
        return {"isError": True, "text": "nmap not found. Install: sudo apt install nmap"}
    result = run_cmd(["nmap"] + flags + ["-oN", "-", target], timeout=120)
    out = result["stdout"] or result["stderr"]
    return {"isError": not result["success"], "text": f"Network scan ({scan_type}) on {target}:\\n\\n{out}"}


def handle_port_scan(args: dict) -> dict:
    target = args["target"]
    ports = args.get("ports", "1-65535")
    if not _shutil.which("nmap"):
        return {"isError": True, "text": "nmap not found. Install: sudo apt install nmap"}
    result = run_cmd(["nmap", "-T4", "-sV", "-sC", "-p", ports, target], timeout=300)
    out = result["stdout"] or result["stderr"]
    return {"isError": not result["success"], "text": f"Port scan on {target} (ports {ports}):\\n\\n{out}"}


def handle_detect_rogue_ap(args: dict) -> dict:
    import tempfile, glob as _glob
    iface = args["interface"]
    your_essid = args["your_essid"]
    timeout = clamp(args.get("timeout", 30), 10, 120)
    if err := validate_interface(iface):
        return {"isError": True, "text": err}
    tmp_dir = tempfile.mkdtemp(prefix="rogue_")
    tmp_prefix = os.path.join(tmp_dir, "scan")
    run_cmd(["airodump-ng", iface, "--write", tmp_prefix,
             "--output-format", "csv", "--write-interval", "1"], timeout=timeout)
    csv_file = tmp_prefix + "-01.csv"
    output = "No results."
    if os.path.isfile(csv_file):
        with open(csv_file, "r", errors="ignore") as f:
            lines = f.readlines()
        matches = [l for l in lines if your_essid.lower() in l.lower()]
        output = f'APs matching SSID "{your_essid}":\\n'
        output += "".join(matches) if matches else "None found — no rogue APs detected.\\n"
        output += "\\nFull scan (first 40 lines):\\n" + "".join(lines[:40])
    try:
        for f in _glob.glob(tmp_prefix + "*"):
            os.remove(f)
        os.rmdir(tmp_dir)
    except OSError:
        pass
    return {"isError": False, "text": output}


def handle_packet_sniff(args: dict) -> dict:
    iface = args["interface"]
    if err := validate_interface(iface):
        return {"isError": True, "text": err}
    count = clamp(args.get("count", 100), 1, 10000)
    filt = args.get("filter", "")
    output_file = args.get("output_file", "")
    tool = "tcpdump" if _shutil.which("tcpdump") else ("tshark" if _shutil.which("tshark") else None)
    if tool is None:
        return {"isError": True, "text": "Neither tcpdump nor tshark found. Install one first."}
    if tool == "tcpdump":
        cmd = ["tcpdump", "-i", iface, "-c", str(count), "-nn"]
        if filt:
            cmd.append(filt)
        if output_file:
            cmd.extend(["-w", output_file])
    else:
        cmd = ["tshark", "-i", iface, "-c", str(count)]
        if filt:
            cmd.extend(["-f", filt])
        if output_file:
            cmd.extend(["-w", output_file])
    result = run_cmd(cmd, timeout=120)
    out = result["stdout"] or result["stderr"]
    return {"isError": not result["success"], "text": f"Captured {count} pkts on {iface}:\\n\\n{out}"}


def handle_mac_spoof(args: dict) -> dict:
    iface = args["interface"]
    if err := validate_interface(iface):
        return {"isError": True, "text": err}
    new_mac = args.get("new_mac", "random")
    if new_mac == "random":
        import random
        octets = [random.randint(0, 255) for _ in range(6)]
        octets[0] = (octets[0] & 0xFE) | 0x02  # locally administered, unicast
        mac = ":".join(f"{o:02x}" for o in octets)
    else:
        mac = new_mac
    if err := validate_bssid(mac):
        return {"isError": True, "text": f"Invalid MAC: {err}"}
    outputs = []
    for cmd in [["ip", "link", "set", iface, "down"],
                ["ip", "link", "set", iface, "address", mac],
                ["ip", "link", "set", iface, "up"]]:
        r = run_cmd(cmd, timeout=10)
        outputs.append(r["stdout"] or r["stderr"])
    return {"isError": False, "text": f"MAC spoofed to {mac} on {iface}\\n" + "\\n".join(outputs)}


def handle_wifi_signal_map(args: dict) -> dict:
    import tempfile, glob as _glob
    iface = args["interface"]
    timeout = clamp(args.get("timeout", 20), 5, 60)
    if err := validate_interface(iface):
        return {"isError": True, "text": err}
    if _shutil.which("iwlist"):
        result = run_cmd(["iwlist", iface, "scanning"], timeout=timeout)
        raw = result["stdout"] or result["stderr"]
        keep = [l for l in raw.splitlines()
                if any(k in l for k in ["ESSID", "Signal", "Channel", "Encryption", "Address"])]
        return {"isError": False, "text": f"Signal map ({iface}):\\n\\n" + "\\n".join(keep)}
    tmp_dir = tempfile.mkdtemp(prefix="sigmap_")
    tmp_prefix = os.path.join(tmp_dir, "scan")
    run_cmd(["airodump-ng", iface, "--write", tmp_prefix,
             "--output-format", "csv", "--write-interval", "1"], timeout=timeout)
    csv_file = tmp_prefix + "-01.csv"
    out = "No results."
    if os.path.isfile(csv_file):
        with open(csv_file, "r", errors="ignore") as f:
            out = f.read().strip()
    try:
        for f in _glob.glob(tmp_prefix + "*"):
            os.remove(f)
        os.rmdir(tmp_dir)
    except OSError:
        pass
    return {"isError": False, "text": f"Signal map:\\n\\n{out}"}


def handle_check_wifi_security(args: dict) -> dict:
    import tempfile, glob as _glob
    iface = args["interface"]
    bssid = args["bssid"]
    channel = args["channel"]
    if err := validate_interface(iface):
        return {"isError": True, "text": err}
    if err := validate_bssid(bssid):
        return {"isError": True, "text": err}
    if not 1 <= channel <= 14:
        return {"isError": True, "text": f"Invalid channel {channel}"}
    tmp_dir = tempfile.mkdtemp(prefix="sec_audit_")
    tmp_prefix = os.path.join(tmp_dir, "audit")
    run_cmd(["airodump-ng", "--bssid", bssid, "--channel", str(channel),
             "--write", tmp_prefix, "--output-format", "csv",
             "--write-interval", "1", iface], timeout=20)
    csv_file = tmp_prefix + "-01.csv"
    report = [f"=== WiFi Security Audit: {bssid} (ch {channel}) ===", ""]
    if os.path.isfile(csv_file):
        with open(csv_file, "r", errors="ignore") as f:
            data = f.read()
        if "WPA2" in data:
            report.append("[+] Encryption : WPA2 ✓")
        elif "WPA" in data:
            report.append("[~] Encryption : WPA1 — recommend upgrading to WPA2/WPA3")
        elif "WEP" in data:
            report.append("[!] CRITICAL   : WEP — trivially crackable, change immediately!")
        else:
            report.append("[?] Encryption : Open or unknown — check router settings")
        if "WPS" in data:
            report.append("[!] WPS        : Enabled — vulnerable to Pixie Dust / brute force")
        else:
            report.append("[+] WPS        : Not detected ✓")
        report += ["", "--- Raw scan data (first 2000 chars) ---", data[:2000]]
    else:
        report.append("Could not retrieve data. Ensure monitor mode is active.")
    try:
        for f in _glob.glob(tmp_prefix + "*"):
            os.remove(f)
        os.rmdir(tmp_dir)
    except OSError:
        pass
    return {"isError": False, "text": "\\n".join(report)}


def handle_pmkid_attack(args: dict) -> dict:
    iface = args["interface"]
    bssid = args["bssid"]
    output_file = args["output_file"]
    timeout = clamp(args.get("timeout", 30), 10, 120)
    if err := validate_interface(iface):
        return {"isError": True, "text": err}
    if err := validate_bssid(bssid):
        return {"isError": True, "text": err}
    if not _shutil.which("hcxdumptool"):
        return {"isError": True, "text": "hcxdumptool not found. Install: sudo apt install hcxdumptool"}
    cmd = ["hcxdumptool", "-i", iface, "-o", output_file,
           "--enable_status=1", "--filtermode=2",
           f"--filterlist_ap={bssid}"]
    result = run_cmd(cmd, timeout=timeout)
    out = result["stdout"] or result["stderr"]
    if os.path.isfile(output_file):
        size = os.path.getsize(output_file)
        out += f"\\n\\nCapture: {output_file} ({size} bytes)"
        if size > 0:
            out += f"\\nConvert : hcxpcapngtool -o hash.txt {output_file}"
            out += "\\nCrack   : hashcat -m 22000 hash.txt wordlist.txt"
    return {"isError": False, "text": f"PMKID capture ran {timeout}s:\\n\\n{out}"}


def handle_generate_wordlist(args: dict) -> dict:
    min_len = args["min_len"]
    max_len = args["max_len"]
    charset = args["charset"]
    output_file = args["output_file"]
    pattern = args.get("pattern", "")
    if not _shutil.which("crunch"):
        return {"isError": True, "text": "crunch not found. Install: sudo apt install crunch"}
    if max_len > 12:
        return {"isError": True, "text": "Max length capped at 12 to avoid huge files."}
    cmd = (["crunch", str(min_len), str(max_len), "-t", pattern, "-o", output_file]
           if pattern else
           ["crunch", str(min_len), str(max_len), charset, "-o", output_file])
    result = run_cmd(cmd, timeout=60)
    out = result["stdout"] or result["stderr"]
    if os.path.isfile(output_file):
        out += f"\\nWordlist saved: {output_file} ({os.path.getsize(output_file)} bytes)"
    return {"isError": not result["success"], "text": out}

'''

# ── 3. New TOOL_HANDLERS entries ─────────────────────────────────────────────
NEW_MAP_ENTRIES = (
    '    "network_scan":       handle_network_scan,\n'
    '    "port_scan":          handle_port_scan,\n'
    '    "detect_rogue_ap":    handle_detect_rogue_ap,\n'
    '    "packet_sniff":       handle_packet_sniff,\n'
    '    "mac_spoof":          handle_mac_spoof,\n'
    '    "wifi_signal_map":    handle_wifi_signal_map,\n'
    '    "check_wifi_security":handle_check_wifi_security,\n'
    '    "pmkid_attack":       handle_pmkid_attack,\n'
    '    "generate_wordlist":  handle_generate_wordlist,\n'
)

# ── Apply patches ─────────────────────────────────────────────────────────────
TOOLS_CLOSE = ']\n\n\n# ---------------------------------------------------------------------------\n# Validation helpers'
HANDLERS_MARKER = '# Map tool names to handlers\nTOOL_HANDLERS = {'
MAP_CLOSE = '    "clean_capture": handle_clean_capture,\n}'

assert TOOLS_CLOSE in content,     "TOOLS list close-marker not found — check file format"
assert HANDLERS_MARKER in content, "TOOL_HANDLERS marker not found"
assert MAP_CLOSE in content,       "TOOL_HANDLERS close-marker not found"

content = content.replace(TOOLS_CLOSE, NEW_TOOL_SCHEMAS + TOOLS_CLOSE)
content = content.replace(HANDLERS_MARKER, NEW_HANDLERS + HANDLERS_MARKER)
content = content.replace(MAP_CLOSE, MAP_CLOSE.replace("}", "") + NEW_MAP_ENTRIES + "}")

open(base, "w", encoding="utf-8").write(content)
print("✅  Patch applied successfully!")
print(f"   File size: {os.path.getsize(base):,} bytes")
