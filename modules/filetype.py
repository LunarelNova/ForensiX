import magic

def detect_file_type(file_path):
    print("[+] Detecting real file type...")
    try:
        file_type = magic.from_file(file_path)
        mime_type = magic.from_file(file_path, mime=True)

        print(f"    File Type : {file_type}")
        print(f"    MIME Type : {mime_type}\n")

    except Exception as e:
        print(f"[!] File type detection failed: {e}\n")
