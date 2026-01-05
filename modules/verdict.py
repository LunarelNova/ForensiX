def generate_verdict(signals, trusted=False):
    score = 0

    if signals.get("high_entropy"):
        score += 2
    if signals.get("suspicious_strings"):
        score += 2
    if signals.get("elf_stripped"):
        score += 1
    if signals.get("capabilities"):
        score += 2
    if signals.get("suspicious_sections"):
        score += 2

    if trusted:
        score -= 2

    if score <= 1:
        return "CLEAN", "LOW"
    elif score <= 3:
        return "SUSPICIOUS", "MEDIUM"
    else:
        return "MALICIOUS", "HIGH"
