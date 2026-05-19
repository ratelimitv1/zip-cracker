"""
ZIP Password Cracker - Brute-force password-protected ZIP files with wordlist.
"""

import os
import sys
import zipfile
import time
import threading
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

from colorama import Fore, Style, init
init()

# ─────────────────────────────────────────────────────────────────────────────
#  CONFIG
# ─────────────────────────────────────────────────────────────────────────────
DEFAULT_THREADS = 4
WORDLIST_FILE = "wordlist.txt"

# ─────────────────────────────────────────────────────────────────────────────
#  STATE
# ─────────────────────────────────────────────────────────────────────────────
stats = {"tried": 0, "total": 0}
stats_lock = threading.Lock()
print_lock = threading.Lock()
found = {"password": None}

# ─────────────────────────────────────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────────────────────────────────────
def get_timestamp() -> str:
    return datetime.now().strftime("%H:%M:%S")

def log(log_type: str, message: str):
    timestamp = get_timestamp()
    with print_lock:
        if log_type == "COP":
            tag = f"{Fore.GREEN}COP{Style.RESET_ALL}"
        elif log_type == "DBG":
            tag = f"{Fore.RED}DBG{Style.RESET_ALL}"
        elif log_type == "WAR":
            tag = f"{Fore.YELLOW}WAR{Style.RESET_ALL}"
        elif log_type == "INF":
            tag = f"{Fore.BLUE}INF{Style.RESET_ALL}"
        elif log_type == "SYS":
            tag = f"{Fore.MAGENTA}SYS{Style.RESET_ALL}"
        else:
            tag = f"{Fore.WHITE}{log_type}{Style.RESET_ALL}"
        print(f"{Fore.WHITE}{timestamp}{Style.RESET_ALL}  {tag}  {Fore.WHITE}{message}{Style.RESET_ALL}")

def format_size(bytes_val):
    for unit in ["B", "KB", "MB", "GB"]:
        if bytes_val < 1024:
            return f"{bytes_val:.1f}{unit}"
        bytes_val /= 1024
    return f"{bytes_val:.1f}TB"

# ─────────────────────────────────────────────────────────────────────────────
#  CRACKER
# ─────────────────────────────────────────────────────────────────────────────
def try_password(zip_path: str, password: str) -> bool:
    try:
        with zipfile.ZipFile(zip_path) as zf:
            zf.extractall(pwd=password.encode("utf-8"))
            return True
    except (RuntimeError, zipfile.BadZipFile):
        return False
    except Exception:
        return False

def try_password_test(zip_path: str, password: str) -> bool:
    """Test password without extracting (just read first file)."""
    try:
        with zipfile.ZipFile(zip_path) as zf:
            # Try to read the first file
            first_file = zf.namelist()[0]
            zf.read(first_file, pwd=password.encode("utf-8"))
            return True
    except (RuntimeError, zipfile.BadZipFile):
        return False
    except Exception:
        return False

def crack_chunk(zip_path: str, words: list) -> str:
    for word in words:
        if found["password"]:
            return ""
        word = word.strip()
        if not word:
            continue

        with stats_lock:
            stats["tried"] += 1

        if try_password_test(zip_path, word):
            found["password"] = word
            return word
    return ""

def crack_with_wordlist(zip_path: str, wordlist_path: str, threads: int) -> str:
    if not os.path.exists(wordlist_path):
        log("DBG", f"Wordlist not found | {wordlist_path}")
        return ""

    # Load wordlist
    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
        words = f.readlines()

    stats["total"] = len(words)
    log("INF", f"Wordlist | {len(words):,} passwords")
    log("INF", f"Threads | {threads}")
    print("")

    # Split into chunks
    chunk_size = max(1, len(words) // threads)
    chunks = [words[i:i + chunk_size] for i in range(0, len(words), chunk_size)]

    start_time = time.time()

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = [executor.submit(crack_chunk, zip_path, chunk) for chunk in chunks]

        # Progress
        while not all(f.done() for f in futures):
            if found["password"]:
                break
            with stats_lock:
                tried = stats["tried"]
            elapsed = time.time() - start_time
            rate = tried / max(elapsed, 0.001)
            progress = (tried / max(stats["total"], 1)) * 100
            sys.stdout.write(f"\r  {Fore.LIGHTBLACK_EX}Progress: {tried:,}/{stats['total']:,} ({progress:.1f}%) | {rate:,.0f}/s{Style.RESET_ALL}  ")
            sys.stdout.flush()
            time.sleep(0.3)

    print("")
    return found["password"] or ""

def crack_brute_force(zip_path: str, charset: str, max_length: int) -> str:
    log("INF", f"Charset | {charset[:20]}{'...' if len(charset) > 20 else ''} ({len(charset)} chars)")
    log("INF", f"Max length | {max_length}")
    print("")

    start_time = time.time()
    tried = 0

    def generate(length):
        if length == 1:
            for c in charset:
                yield c
        else:
            for c in charset:
                for rest in generate(length - 1):
                    yield c + rest

    for length in range(1, max_length + 1):
        log("INF", f"Trying length {length}...")
        for password in generate(length):
            tried += 1

            if try_password_test(zip_path, password):
                return password

            if tried % 10000 == 0:
                elapsed = time.time() - start_time
                rate = tried / max(elapsed, 0.001)
                sys.stdout.write(f"\r  {Fore.LIGHTBLACK_EX}Tried: {tried:,} | {rate:,.0f}/s{Style.RESET_ALL}  ")
                sys.stdout.flush()

    print("")
    return ""

# ─────────────────────────────────────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────────────────────────────────────
def main():
    if os.name == "nt":
        os.system("")

    os.system('cls' if os.name == 'nt' else 'clear')
    print("")

    log("SYS", "ZIP Password Cracker")
    print("")

    # ZIP file
    zip_path = input(f"{Fore.LIGHTBLACK_EX}[{Fore.WHITE}?{Fore.LIGHTBLACK_EX}]{Style.RESET_ALL} ZIP file path: ").strip().strip('"')
    if not zip_path or not os.path.exists(zip_path):
        log("DBG", "File not found")
        return

    # Verify it's a valid ZIP
    try:
        with zipfile.ZipFile(zip_path) as zf:
            file_count = len(zf.namelist())
            # Check if encrypted
            info = zf.infolist()[0]
            is_encrypted = info.flag_bits & 0x1
    except Exception as e:
        log("DBG", f"Invalid ZIP | {str(e)[:40]}")
        return

    if not is_encrypted:
        log("WAR", "This ZIP is not password-protected")
        return

    file_size = os.path.getsize(zip_path)
    log("INF", f"File | {os.path.basename(zip_path)}")
    log("INF", f"Size | {format_size(file_size)}")
    log("INF", f"Files inside | {file_count}")
    log("INF", "Status | Password protected")
    print("")

    # Mode
    print(f"{Fore.LIGHTBLACK_EX}  Modes:{Style.RESET_ALL}")
    print(f"{Fore.WHITE}  1 - Wordlist attack{Style.RESET_ALL}")
    print(f"{Fore.WHITE}  2 - Brute force{Style.RESET_ALL}")
    print("")

    mode = input(f"{Fore.LIGHTBLACK_EX}[{Fore.WHITE}?{Fore.LIGHTBLACK_EX}]{Style.RESET_ALL} Select mode: ").strip()

    start_time = time.time()
    password = ""

    if mode == "1":
        wordlist_input = input(f"{Fore.LIGHTBLACK_EX}[{Fore.WHITE}?{Fore.LIGHTBLACK_EX}]{Style.RESET_ALL} Wordlist path (Default: {WORDLIST_FILE}): ").strip()
        wordlist = wordlist_input if wordlist_input else WORDLIST_FILE

        try:
            threads_input = input(f"{Fore.LIGHTBLACK_EX}[{Fore.WHITE}?{Fore.LIGHTBLACK_EX}]{Style.RESET_ALL} Threads (Default: {DEFAULT_THREADS}): ").strip()
            threads = int(threads_input) if threads_input else DEFAULT_THREADS
        except ValueError:
            threads = DEFAULT_THREADS

        print("")
        password = crack_with_wordlist(zip_path, wordlist, threads)

    elif mode == "2":
        charset_input = input(f"{Fore.LIGHTBLACK_EX}[{Fore.WHITE}?{Fore.LIGHTBLACK_EX}]{Style.RESET_ALL} Charset (Default: lowercase+digits, 'all' for full): ").strip()
        if not charset_input:
            charset = "abcdefghijklmnopqrstuvwxyz0123456789"
        elif charset_input == "all":
            charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*"
        else:
            charset = charset_input

        try:
            max_len_input = input(f"{Fore.LIGHTBLACK_EX}[{Fore.WHITE}?{Fore.LIGHTBLACK_EX}]{Style.RESET_ALL} Max length (Default: 5): ").strip()
            max_length = int(max_len_input) if max_len_input else 5
        except ValueError:
            max_length = 5

        print("")
        password = crack_brute_force(zip_path, charset, max_length)

    else:
        log("DBG", "Invalid mode")
        return

    elapsed = time.time() - start_time
    print("")

    if password:
        log("COP", f"PASSWORD FOUND | {password}")
        log("INF", f"Time | {elapsed:.2f}s")
        log("INF", f"Attempts | {stats['tried']:,}")

        # Ask to extract
        print("")
        extract = input(f"{Fore.LIGHTBLACK_EX}[{Fore.WHITE}?{Fore.LIGHTBLACK_EX}]{Style.RESET_ALL} Extract files? (y/n): ").strip().lower()
        if extract == "y":
            out_dir = os.path.splitext(zip_path)[0]
            os.makedirs(out_dir, exist_ok=True)
            try:
                with zipfile.ZipFile(zip_path) as zf:
                    zf.extractall(path=out_dir, pwd=password.encode("utf-8"))
                log("COP", f"Extracted to | {out_dir}")
            except Exception as e:
                log("DBG", f"Extract failed | {str(e)[:40]}")
    else:
        log("DBG", "Password not found")
        log("INF", f"Time | {elapsed:.2f}s")
        log("INF", "Try a bigger wordlist or longer brute force")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("")
        log("WAR", "Interrupted")
