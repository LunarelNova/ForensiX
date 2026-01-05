from elftools.elf.elffile import ELFFile

CAPABILITY_MAP = {
    "network": [
        "socket", "connect", "send", "recv", "bind", "listen"
    ],
    "execution": [
        "system", "execve", "popen", "fork"
    ],
    "privilege": [
        "setuid", "setgid", "ptrace"
    ],
    "filesystem": [
        "unlink", "remove", "rmdir", "rename"
    ]
}


def detect_capabilities(file_path, verbose=False):
    print("\n[+] Detecting binary capabilities...")

    capabilities = {k: set() for k in CAPABILITY_MAP}

    try:
        with open(file_path, "rb") as f:
            elf = ELFFile(f)
            dynsym = elf.get_section_by_name(".dynsym")

            if not dynsym:
                print("    No dynamic symbols found")
                return capabilities

            for symbol in dynsym.iter_symbols():
                name = symbol.name
                for cap, funcs in CAPABILITY_MAP.items():
                    if name in funcs:
                        capabilities[cap].add(name)

        for cap, hits in capabilities.items():
            if hits:
                print(f"    {cap.capitalize():<12}: {', '.join(hits)}")
            elif verbose:
                print(f"    {cap.capitalize():<12}: None")

    except Exception as e:
        print(f"    Capability detection failed: {e}")

    return capabilities
