import hashlib


def file_hashes(filepath):
    print("[+] Calculating hashes...")

    hashes = {
        "MD5": hashlib.md5(),
        "SHA1": hashlib.sha1(),
        "SHA256": hashlib.sha256()
    }

    with open(filepath, "rb") as f:
        while chunk := f.read(8192):
            for h in hashes.values():
                h.update(chunk)

    for name, h in hashes.items():
        print(f"    {name}: {h.hexdigest()}")
