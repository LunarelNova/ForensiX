import os
import time


def file_metadata(filepath):
    print("\n[+] Extracting metadata...")

    stats = os.stat(filepath)

    print(f"    Size      : {stats.st_size} bytes")
    print(f"    Created   : {time.ctime(stats.st_ctime)}")
    print(f"    Modified  : {time.ctime(stats.st_mtime)}")
    print(f"    Accessed  : {time.ctime(stats.st_atime)}")
