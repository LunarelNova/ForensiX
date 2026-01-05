#!/usr/bin/env python3

import argparse
import hashlib
import os
import subprocess
import re
import json
from datetime import datetime

from modules.mitre import map_mitre
from modules.entropy import analyze_entropy
from modules.capabilities import detect_capabilities
from modules.elf_analysis import analyze_elf
from modules.profiles import build_profiles

# ======================
# Optional ELF support
# ======================
try:
    from elftools.elf.elffile import ELFFile
    ELF_SUPPORTED = True
except ImportError:
    ELF_SUPPORTED = False

# ======================
# Trusted system paths
# ======================
TRUSTED_PATHS = [
    "/bin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/lib/",
    "/lib64/"
]

# ======================
# Known system binary hashes
# ======================
KNOWN_SYSTEM_HASHES = {
    "9b35842f2edf445d16ba6aea160f82593f377aca68e5b84d217be08961339b8e",  # ls
    "cfb5fd8f165b1f5702f97463ccd889baa9a13994ca42a7f6f87be9ae57f8bd55"   # bash
}

# ======================
# Safe execution wrapper
# ======================
def safe_run(cmd):
    try:
        return subprocess.getoutput(cmd)
    except Exception:
        return ""

# ======================
# Banner
# ======================
def banner():
    print(r"""
███████╗ ██████╗ ██████╗ ███████╗███╗   ██╗██╗██╗  ██╗
██╔════╝██╔═══██╗██╔══██╗██╔════╝████╗  ██║██║╚██╗██╔╝
█████╗  ██║   ██║██████╔╝█████╗  ██╔██╗ ██║██║ ╚███╔╝
██╔══╝  ██║   ██║██╔══██╗██╔══╝  ██║╚██╗██║██║ ██╔██╗
██║     ╚██████╔╝██║  ██║███████╗██║ ╚████║██║██╔╝ ██╗
╚═╝      ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚═╝╚═╝  ╚═╝
""")
    print("ForensiX — Digital Forensics Toolkit")
    print("Creator : Lunarel (AN)\n")

# ======================
# Hashing
# ======================
def calculate_hashes(path):
    print("[+] Calculating hashes...")
    hashes = {
        "MD5": hashlib.md5(),
        "SHA1": hashlib.sha1(),
        "SHA256": hashlib.sha256()
    }

    with open(path, "rb") as f:
        while chunk := f.read(8192):
            for h in hashes.values():
                h.update(chunk)

    results = {}
    for name, h in hashes.items():
        digest = h.hexdigest()
        results[name] = digest
        print(f"    {name}: {digest}")

    return results

# ======================
# Metadata
# ======================
def metadata(path):
    print("\n[+] Extracting metadata...")
    try:
        stat = os.stat(path)
        print(f"    Size      : {stat.st_size} bytes")
        print(f"    Created   : {datetime.fromtimestamp(stat.st_ctime)}")
        print(f"    Modified  : {datetime.fromtimestamp(stat.st_mtime)}")
        print(f"    Accessed  : {datetime.fromtimestamp(stat.st_atime)}")
    except PermissionError:
        print("    ⚠ Permission denied")

# ======================
# IOC Extraction
# ======================
def extract_iocs(path):
    print("\n[+] Extracting suspicious strings & IOCs...")
    output = safe_run(f"strings {path}")

    ip_re = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    url_re = r"https?://[^\s]+"
    email_re = r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"

    ips = set(re.findall(ip_re, output))
    urls = set(re.findall(url_re, output))
    emails = set(re.findall(email_re, output))

    if ips:
        print("    IP Addresses:")
        for ip in ips:
            print(f"      - {ip}")

    if urls:
        print("    URLs:")
        for url in urls:
            print(f"      - {url}")

    if emails:
        print("    Emails:")
        for e in emails:
            print(f"      - {e}")

    if not ips and not urls and not emails:
        print("    ✓ No obvious IOCs found")

    return {
        "suspicious_strings": bool(ips or urls or emails)
    }

# ======================
# Verdict Engine (CORRECTED)
# ======================
def verdict(signals):
    score = 0
    reasons = []

    high_entropy = signals.get("high_entropy", False)
    stripped = signals.get("elf_stripped", False)
    suspicious_strings = signals.get("suspicious_strings", False)
    capabilities = signals.get("capabilities", {})
    trusted = signals.get("trusted", False)
    hash_trusted = signals.get("hash_trusted", False)
    is_elf = signals.get("is_elf", False)

    # ---- Absolute trust ----
    if hash_trusted:
        print("\n[+] Final Verdict")
        print("    Verdict    : BENIGN")
        print("    Confidence : HIGH")
        print("    Reasons:")
        print("      - Cryptographic hash matches known system binary")
        return

    # ---- Ignore entropy for non-executables ----
    if high_entropy and not is_elf:
        reasons.append("High entropy in non-executable file")
        high_entropy = False

    # ---- Scoring ----
    if high_entropy:
        score += 2
        reasons.append("High entropy executable")

    if stripped and is_elf:
        score += 1
        reasons.append("Stripped ELF binary")

    if suspicious_strings:
        score += 2
        reasons.append("Suspicious IOCs detected")

    cap_count = 0
    for cap, hits in capabilities.items():
        if hits:
            cap_count += 1

    if cap_count >= 2:
        score += 2
        reasons.append("Multiple sensitive capabilities")

    # ---- Context dampening ----
    if trusted:
        score -= 3
        reasons.append("Located in trusted system path")

    if cap_count and not suspicious_strings:
        score -= 1
        reasons.append("Capabilities consistent with system utility")

    # ---- Verdict ----
    print("\n[+] Final Verdict")

    if score >= 6:
        verdict = "MALICIOUS"
        confidence = "HIGH"
    elif score >= 3:
        verdict = "SUSPICIOUS"
        confidence = "MEDIUM"
    else:
        verdict = "BENIGN"
        confidence = "LOW"

    print(f"    Verdict    : {verdict}")
    print(f"    Confidence : {confidence}")
    print("    Reasons:")
    for r in reasons:
        print(f"      - {r}")

# ======================
# Main
# ======================
def main():
    parser = argparse.ArgumentParser(description="ForensiX — Digital Forensics Toolkit")
    parser.add_argument("-f", "--file", required=True, help="Target file")
    args = parser.parse_args()

    if not os.path.isfile(args.file):
        print("[!] File not found")
        return

    banner()
    print(f"[+] Analyzing file: {args.file}\n")

    trusted_path = any(args.file.startswith(p) for p in TRUSTED_PATHS)

    hashes = calculate_hashes(args.file)
    metadata(args.file)

    signals = {}
    signals.update(analyze_entropy(args.file))
    signals.update(extract_iocs(args.file))

    if ELF_SUPPORTED:
        signals.update(analyze_elf(args.file))

    signals["capabilities"] = detect_capabilities(args.file)
    signals["trusted"] = trusted_path
    signals["hash_trusted"] = hashes["SHA256"] in KNOWN_SYSTEM_HASHES

    signals["mitre"] = map_mitre(signals)
    signals["profiles"] = build_profiles(signals)

    print("\n[+] Behavioral Profiles Identified")
    if signals["profiles"]:
        for p in signals["profiles"]:
            print(f"    - {p}")
    else:
        print("    None")

    verdict(signals)

    print("\n[+] MITRE ATT&CK Mapping")
    if signals["mitre"]:
        for m in signals["mitre"]:
            print(f"    - {m['id']} | {m['tactic']} → {m['technique']}")
    else:
        print("    None")

    print("\n[✓] Analysis completed successfully.")

if __name__ == "__main__":
    main()
