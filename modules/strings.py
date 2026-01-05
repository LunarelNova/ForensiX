import subprocess
import re

def extract_iocs(file_path, verbose=False):
    signals = {
        "suspicious_strings": False,
        "ioc_count": 0
    }

    try:
        output = subprocess.getoutput(f"strings {file_path}")

        if verbose:
            print("\n    [Verbose] Raw string dump (first 200):")
            for line in output.splitlines()[:200]:
                print(f"      {line}")

        ip_re = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
        url_re = r"https?://[^\s]+"
        email_re = r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"

        ips = set(re.findall(ip_re, output))
        urls = set(re.findall(url_re, output))
        emails = set(re.findall(email_re, output))

        if urls or emails or ips:
            signals["suspicious_strings"] = True

        signals["ioc_count"] = len(ips) + len(urls) + len(emails)

        if urls:
            print("    URLs:")
            for u in urls:
                print(f"      - {u}")

        if emails:
            print("    Emails:")
            for e in emails:
                print(f"      - {e}")

        if not urls and not emails and not ips:
            print("    ✓ No obvious IOCs found")

    except Exception:
        pass

    return signals
