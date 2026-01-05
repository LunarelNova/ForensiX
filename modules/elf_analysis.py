from elftools.elf.elffile import ELFFile


def analyze_elf(file_path, verbose=False):
    signals = {
        "elf": False,
        "elf_stripped": False,
        "suspicious_sections": False
    }

    try:
        with open(file_path, "rb") as f:
            elf = ELFFile(f)
            signals["elf"] = True

            # Check if stripped
            signals["elf_stripped"] = elf.get_section_by_name(".symtab") is None

            # Known normal sections
            normal_sections = {
                ".text", ".data", ".bss", ".rodata", ".plt", ".got",
                ".dynamic", ".interp", ".note.gnu.build-id",
                ".note.gnu.property", ".gnu.hash", ".dynsym", ".dynstr",
                ".gnu.version", ".gnu.version_r", ".rela.dyn",
                ".relr.dyn", ".init", ".fini",
                ".eh_frame", ".eh_frame_hdr",
                ".init_array", ".fini_array",
                ".data.rel.ro", ".comment",
                ".gnu_debuglink", ".shstrtab"
            }

            suspicious = False
            for section in elf.iter_sections():
                if section.name not in normal_sections and section.data_size > 0:
                    suspicious = True

            signals["suspicious_sections"] = suspicious

            if verbose:
                print("\n    Section Overview:")
                for s in elf.iter_sections():
                    print(f"      - {s.name:<18} Size: {s.data_size}")

    except Exception:
        # Not an ELF file or unreadable
        pass

    return signals
