# ShiftyShell Research Prototype

> **Educational Security Research Project**  
> This repository contains a controlled-lab prototype of an encrypted remote command channel, developed for learning, analysis, and defensive security research.  
> **It is intended for use only within isolated test environments that you own.  
> Do not deploy on any system without explicit authorization.**

---

## Overview

**ShiftyShell** is a research project exploring encrypted communication channels, polymorphic behavior, and detection methodologies.  
It implements a minimal remote command interface instrumented for **cryptographic study**, **traffic analysis**, and **malware detection research**.

This project demonstrates:

- A hybrid encryption design using:
  - **RSA** for key exchange
  - **AES‑CBC** and **ChaCha20** for alternating command‑channel encryption
- A persistent command loop for simulated shell interaction
- Poly-algorithm behavior: encryption switches every N commands
- Analysis artifacts for understanding:
  - Static signatures
  - Dynamic behavior
  - Network traffic characteristics
- YARA rule experimentation for detection engineering

The goal is **to better understand how secure channels behave under analysis**, how encryption patterns impact detectability, and how defenders can identify polymorphic behavior.

---

## Repository Structure
shifty-shell/
├── client.py # Research client component
├── listener.py # Research command listener
├── requirements.txt
├── analysis/ # Safe-to-share analysis artifacts
│ ├── README.md # Summary of analysis approach
│ ├── py_rule.yar # YARA rule used for static evaluation
│ ├── strace_redacted.log # System call trace (redacted)
│ ├── tcp_dump_redacted.txt # Example network metadata logs (scrubbed)
│ ├── tcp_stream_redacted.txt # Example encrypted channel data (scrubbed)
| └── redact_logs.py # script can be used to anonymize log files before sharing.  
└── README.md # You are here


> **Note:**  
> Binary payloads, real PCAP files, and unredacted logs have been intentionally excluded to keep the repository safe and appropriate for public sharing.

---

## Technical Goals

This project was built to practice and demonstrate:

### **1. Applied Cryptography**
- Generating RSA keypairs
- Securely exchanging symmetric keys
- Implementing AES‑CBC encryption/decryption
- Using ChaCha20 with nonce management
- Handling rotating crypto states cleanly

### **2. Secure Network Programming**
- Managing encrypted sockets in Python
- Designing a simple encrypted command channel
- Handling session state and reauthentication

### **3. Detection & Analysis Skills**
- Using `strace` and `ltrace` for dynamic inspection
- Generating and interpreting YARA rules
- Examining encrypted traffic patterns
- Identifying potential detection vectors

### **4. Software Architecture**
- Organizing multi‑component systems
- Handling serialization and message framing
- Packaging research code for testing and analysis

---

## Setup (Lab Environment Only)

### Requirements
- Python 3.10+
- Linux or Linux VM recommended for analysis

### Install
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Usage (Local Test Environment)
1. Start the Listener (analysis VM)
```bash
python3 listener.py
```

- Generates an RSA keypair

- Listens on [PORT]

- Accepts a single encrypted session

2. Run the Client (same VM or another VM you control)
```bash
python3 client.py
```

You may then interact using commands such as:
```
>>> whoami
>>> ls
>>> echo "test"
>>> exit
```

All communication is encrypted.
Every N commands, the client switches between AES‑CBC and ChaCha20 to enable behavioral study.

## Analysis Artifacts

The analysis/ directory contains safe-to-share examples used for:

- Studying process behavior (strace.log)
- Observing encrypted traffic framing (tcp_stream.txt)
- Testing YARA rules (py_rule.yar)
- Reviewing detection heuristics and signatures

Sensitive or identifying information has been removed.

## Known Limitations

- Not a production system — for learning and experimentation only
- No TTY emulation (commands are simple subprocess calls)
- Linux‑focused due to shell invocation behavior
- IP configuration is static unless modified for testing

## Ethical Statement

This project exists solely for educational and defensive research purposes:
- understanding encryption behavior
- improving detection techniques
- learning safe analysis practices
- studying system interactions in controlled environments

Do not use this code on any machine you do not own or administer, and do not deploy it on networks without explicit permission.

## License

MIT — for educational use.
