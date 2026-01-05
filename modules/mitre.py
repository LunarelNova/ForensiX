def map_mitre(signals):
    techniques = []

    # High entropy → Packed / Obfuscated
    if signals.get("high_entropy"):
        techniques.append({
            "tactic": "Defense Evasion",
            "technique": "Obfuscated Files or Information",
            "id": "T1027"
        })

    # ELF stripped → Symbol removal
    if signals.get("elf_stripped"):
        techniques.append({
            "tactic": "Defense Evasion",
            "technique": "Strip Binary Symbols",
            "id": "T1027.007"
        })

    # Network capability
    caps = signals.get("capabilities", {})
    if caps.get("network"):
        techniques.append({
            "tactic": "Command and Control",
            "technique": "Application Layer Protocol",
            "id": "T1071"
        })

    # Execution capability
    if caps.get("execution"):
        techniques.append({
            "tactic": "Execution",
            "technique": "Command and Scripting Interpreter",
            "id": "T1059"
        })

    # Privilege-related capability
    if caps.get("privilege"):
        techniques.append({
            "tactic": "Privilege Escalation",
            "technique": "Abuse Elevation Control Mechanism",
            "id": "T1548"
        })

    return techniques

