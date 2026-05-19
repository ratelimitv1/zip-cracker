# ZIP Cracker

Brute-force password-protected ZIP files with wordlist or charset attack. Multi-threaded with progress display and auto-extraction.

---

## Features

- Wordlist attack (multi-threaded)
- Brute force attack (configurable charset and length)
- Progress display with speed
- Auto-extract on success
- Validates ZIP encryption before starting

---

## Requirements

- Python 3.8+
- colorama

---

## Installation

```bash
git clone https://github.com/ratelimitv1/zip-cracker.git
cd zip-cracker
pip install -r requirements.txt
```

---

## Usage

```bash
python main.py
```

You need a wordlist file (e.g. rockyou.txt) for wordlist mode.

---

## License

MIT
