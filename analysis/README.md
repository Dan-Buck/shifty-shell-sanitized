# ANALYSIS

# Static Analysis Investigation Summary

## Techniques Used
- **File Type Identification:**  
  Used `file` and `binwalk` to confirm the binary is an ELF 64-bit executable and observed multiple compressed data sections (zlib compressed), indicating packing.

- **Signature Scanning:**  
  Attempted to use `yara` with custom rules to detect known patterns.  
  Created a simple YARA rule targeting the PyInstaller `MEIPASS` string, successfully detecting the binary as PyInstaller-packed.

- **Content Extraction:**  
  Considered extracting the PyInstaller archive contents to inspect embedded Python bytecode and resources for hardcoded values or identifiable strings (e.g., IP addresses).

## Findings
- The binary is an ELF executable packed with multiple compressed sections, consistent with PyInstaller packaging.
- YARA confirmed the presence of PyInstaller artifacts via signature matching.
- No hardcoded encryption keys found, but some strings like IP addresses may be present and detectable.
- The packing and compression layers add some obfuscation but can be unpacked or detected with known tools.

## Possible Next Steps to Improve Obfuscation
- Apply **Python code obfuscation** prior to packaging (e.g., using `pyarmor`, `Cython`).
- Implement **custom packing/encryption layers** on top of PyInstaller to encrypt embedded bytecode.
- Introduce **polymorphic packing or runtime self-modification** to thwart signature-based detection.
- Remove or obfuscate sensitive strings like IP addresses by encrypting or retrieving them dynamically.

- Minimize the binary footprint by excluding unnecessary modules during packaging.


##  Dynamic Analysis of Polymorphic Reverse Shell

###  Tools & Configuration
- **Tool Used:** `strace` (with flags: `-f -tt -e trace=network,process,memory,file`)
- **Environment:** Ubuntu VM running PyInstaller-compiled `client` binary
- **Trace Log:** Captured to `strace.log`

---

###  Observed Behaviors

#### 1. **Process Activity**
- The binary spawns no child processes beyond the initial execution.
- No shell (`/bin/sh`, `/bin/bash`) invocations were observed in this test run (though this may occur after connection).

#### 2. **Memory Behavior**
- Use of `mmap` and `mprotect` indicates dynamic memory allocation and permission changes, suggesting runtime code handling.
- These operations are often linked to:
  - Python interpreter behavior
  - Possible self-modifying code patterns or unpacking layers

#### 3. **Randomness & Key Generation**
- Calls to `/dev/urandom` and `getrandom()` were observed.
- Confirms runtime generation of encryption keys (ChaCha20, AES) as intended.
- No reuse or static keys found in memory access logs.

#### 4. **File Access**
- Only standard Python environment libraries and internal PyInstaller files were accessed.
- No configuration files or local plaintext secrets were read.
- Hardcoded IP address appears indirectly via embedded logic — not in file IO.

#### 5. **Network Behavior**
- Single outbound `connect()` system call to the listener IP/port.
- Successful `sendto()` and `recvfrom()` calls post-connection confirm encrypted communication channel setup.

---

### Functional Variability
- Multiple runs show differing entropy reads and memory behavior due to polymorphic key generation.
- Execution flow changes slightly with encryption mode swaps (AES ↔ ChaCha20), observable in control flow and buffer sizes.

---

###  Next Steps
- Confirm dynamic code region changes using `gdb` with memory watches on `.text` or heap segments.
- Combine with `ltrace` or `gdb` to track encryption function pointer redirection in real time.
- Automate logging differences across sessions to validate polymorphic runtime traits.


## Network Traffic Analysis Summary

### Objective
To observe and analyze the encrypted communications between the polymorphic reverse shell client and server. Focus was placed on identifying:
- Initial handshake and key exchange
- Transmission of encrypted payloads
- Session-specific behavior
- Stealth and obfuscation patterns

---

### Captured Traffic (Wireshark)

**Observed Protocols:**
- TCP over custom port (likely chosen for stealth)
- Raw byte streams without recognizable application-layer headers

**Key Findings:**

| Phase                     | Description                                                                 |
|--------------------------|-----------------------------------------------------------------------------|
| RSA Key Exchange      | Public key received from server, client encrypts session key for forward secrecy |
| AES/ChaCha20 Switch   | Initial packets contain a symmetric key and nonce sent from server to client |
| Encrypted Session     | Following key exchange, packets contain Base64-encoded or binary encrypted data |
| Polymorphism Observed | Key material and resulting ciphertext differ per session, indicating dynamic key generation |
| Packet Sizes Vary     | Suggests polymorphic encryption output—no static block sizes or detectable patterns |

**Data Excerpts Captured:**
- Public key block (PEM)
- Encrypted ChaCha20 key and nonce
- Multiple base64-encoded blocks, presumably representing encrypted commands or beacon responses

---

### Analysis Insights

- **Strong Encryption in Transit**: No plaintext data observed after handshake. All communication is encrypted with dynamically generated keys.
- **Traffic Timing Patterns**: Periodic beaconing may be detectable under longer capture windows.
- **Evasion Techniques**:
  - Uncommon port avoids standard signatures.
  - No HTTP, TLS, or protocol headers — purely raw encrypted content.

---

### Next Steps

- Correlate packet timestamps with execution phases (e.g., key exchange, beacon, command).
- Add jitter or padding to obfuscate timing signatures.
- Consider tunneling handshake inside legitimate protocols (e.g., HTTP/2, DNS-over-HTTPS).

