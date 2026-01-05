# ======================
# Behavioral Profiling
# ======================

def build_profiles(signals):
    profiles = []

    # ---- Packing / Obfuscation ----
    if (
        signals.get("high_entropy")
        and signals.get("elf_stripped")
    ):
        profiles.append("packed_binary")

    # ---- Network-capable binary ----
    caps = signals.get("capabilities", {})
    if caps.get("network"):
        profiles.append("network_tool")

    # ---- Privilege manipulation ----
    if caps.get("privilege"):
        profiles.append("privilege_abuse_candidate")

    # ---- Execution helper / LOLBin-like ----
    if caps.get("execution"):
        profiles.append("execution_helper")

    # ---- File system interaction ----
    if caps.get("filesystem"):
        profiles.append("filesystem_operator")

    return profiles
