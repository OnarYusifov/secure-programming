# yunarpass: a secure local password manager

Project report (draft for Checkpoint 3)

ICS0022 Secure Programming, TalTech School of Information Technologies, autumn 2026

Author: &lt;name&gt;, &lt;student code&gt;

Date: 27 November 2026

---

## Abstract

This report describes yunarpass, a local password manager for several users on one computer. Each
user has an own vault file. The vault is encrypted with AES-256-GCM under a random data key. A key
derived from the master password with Argon2id protects the data key. A paper recovery key gives a
second way into the vault. The program is written in Python 3.12 and runs as a command-line prompt
on Windows and Linux.

The project starts from a threat model with misuse cases. The model has 28 rated threats against
nine assets. Each threat has a mitigation in the code and a test that proves it. The report explains
how each component works and which secure programming techniques it uses: authenticated
encryption, a memory-hard key derivation function, allow-list input validation, safe file input and
output against link and race attacks, owner-only file permissions, key buffers that are locked in
RAM and overwritten with zeros, an ownership check on every record operation, a structured audit
log without secrets, and generic error messages.

The test suite has 494 test functions, which run as 1351 tests, with 95% branch coverage on Windows
alone. Static analysis (ruff, mypy, bandit), a dependency audit (pip-audit), mutation fuzz tests
and a secret scan check the code. The report ends with the residual risks, the lessons learned and
the limits of secure memory handling in Python.

## Contents

1. Introduction
2. Implementation
3. Security analysis
4. Conclusion
5. References

Appendix A. Where to find the full tables

## Abbreviations and terms

| Term | Meaning |
|---|---|
| AAD | Associated data: data that AEAD authenticates but does not encrypt |
| ACL | Access control list (Windows file permissions) |
| AEAD | Authenticated encryption with associated data [28] |
| AES-GCM | The AES block cipher in Galois/Counter Mode, an AEAD [3] |
| Argon2id | A memory-hard password hashing function and KDF [1] |
| CI | Continuous integration: checks that run on every change |
| CSPRNG | Cryptographically secure pseudo-random number generator |
| CWE | Common Weakness Enumeration, a list of software weakness types |
| DEK | Data encryption key: the random key that encrypts the vault body |
| HKDF | HMAC-based key derivation function [2] |
| KDF | Key derivation function |
| KEK | Key encryption key: a key that encrypts (wraps) the DEK |
| Nonce | A number that the program uses once per encryption under one key |
| REPL | Read-eval-print loop: the interactive command prompt |
| TOCTOU | Time of check to time of use: a race between a check and the use [13] |
| Vault | The encrypted file that holds the entries of one user |

---

## 1 Introduction

### 1.1 Background

People use many online accounts, and each account needs a strong and different password. Nobody can
remember tens of random passwords. A password manager keeps these passwords in one place and
protects them with one master password. This makes the password manager a high-value target: an
attacker who opens the vault gets every account of the user.

A password manager must therefore keep the stored data secret and correct, also when the attacker
has a copy of the files. It must also keep secrets out of places that are easy to read: the screen,
the clipboard, log files, error messages, crash dumps and the swap file.

### 1.2 Objectives

The project brief [23] gives these requirements for a secure password manager:

1. Store credentials with strong encryption, and let users add, show, change and delete them.
2. Let users open their vault with a master password that is never stored in plaintext.
3. Remove sensitive data from memory after use, with secure allocation and release.
4. Validate all user input against injection and keep data correct.
5. Give a simple interface that never shows passwords in cleartext.
6. Enforce per-user ownership on every record operation.
7. Handle errors without a leak of sensitive data, and log key events without secrets.

The project adds these objectives of its own:

- Make a threat model first, and trace every threat to code and tests.
- Fail securely: refuse an operation when a check fails, and never repair data silently.
- Make every claim in the documents testable, and test it on Windows and Linux.

### 1.3 Scope

yunarpass is a local program. It does not use a network, a server or a cloud. Several users can have
accounts on one computer, and each user has one encrypted vault file. A vault holds login entries:
name, username, password, URL and notes.

The program can generate passwords, copy a password to the clipboard and clear it again, lock itself
after five minutes without input, change the master password, and open the vault with the recovery
key.

These items are not in this version: TOTP secrets and SSH keys (planned in the design as UC9 and
UC10), a graphical user interface, browser integration, sync and shared vaults. Section 4.4 explains
this decision. The design also does not protect against a compromised operating system or malware
with administrator rights (DESIGN.md §3, *Assumptions*).

### 1.4 Relevance to the course

The project applies the main topics of the course to one program. Table 1 shows where.

Table 1. Course topics and where the project applies them.

| Course topic | Where it is applied |
|---|---|
| Introduction and key concepts: principles, threat modelling [19], [20], [7] | Assets, trust boundaries and misuse cases (Section 3.1); least privilege, defence in depth, fail securely, deny by default |
| Secure file I/O, Week 3 [21] | The storage layer: path validation, links, TOCTOU, permissions (Section 2.5) |
| Strings and input validation, Week 4 [22] | Allow-lists, length limits, output sanitization (Section 2.8) |
| Integer security, Week 5 [34], [35], [36] | Both bounds of every number checked before it sizes anything; lengths checked before they reach C code through `ctypes` (Sections 2.7, 2.8) |
| Buffer overflows, Week 6 [37] | Python is bounds-checked; the one place with raw memory access (`memory.py`) takes its sizes from the buffer itself |
| Formatted output and format strings, Week 7 [38], [39] | User text is never a format string; all output templates are constants (Section 2.8) |
| Secure error handling, Week 9 [40] | Generic messages, no tracebacks, one login error for every cause, an audit log (Section 2.10) |
| Protecting secret information, Weeks 10–11 [41] | AEAD, envelope encryption, Argon2id, the NIST password rules, key buffers in locked memory, access control (Sections 2.4, 2.6, 2.7) |
| Secure software testing and analysis, Week 12 [42] | Negative tests, static analysis, fuzz testing, code inspection (Section 3.4) |
| Special topics: DevSecOps, Week 13 [43] | CI with security scans, pinned dependencies, a local check script (Section 2.11) |

Python is memory-safe, so buffer overflows and format-string attacks are not possible in the
program code. The cost is that Python cannot reliably erase secrets from memory. Section 2.7
explains how the project handles that limit.

### 1.5 Structure of the report

Section 2 describes the implementation, one component at a time. Section 3 gives the security
analysis: the threat model, the mitigations, the residual risks and the tests. Section 4 gives the
conclusion. The design document (DESIGN.md) holds the full tables, and this report links to them.

---

## 2 Implementation

### 2.1 Assets

The first step of the threat model lists what the program must protect. Table 2 gives a short form;
DESIGN.md §1 gives the full table.

Table 2. Assets of the password manager (C = confidentiality, I = integrity, A = availability).

| # | Asset | Where it is | Protect |
|---|---|---|---|
| A1 | Stored credentials | Encrypted in the vault file; plaintext in RAM while unlocked | C, I, A |
| A2 | Master password | Memory of the user, keyboard input, RAM until the key is derived | C |
| A3 | Keys: KEK and DEK | Locked RAM only; the DEK is on disk only in wrapped form | C |
| A4 | Vault file | Disk, one file per user | I, A |
| A5 | Account records (`users.json`) | Disk | I |
| A8 | Transient output: clipboard, screen, scrollback | Operating system, terminal | C |
| A9 | Recovery key | Paper; RAM while in use | C |

The keys (A3) are more valuable than the master password. An attacker who has the DEK does not need
the password at all.

### 2.2 Architecture

The program has six components. The user interface is a thin layer on the core, so a different
interface can use the same security code. The interface never handles keys or files directly.
Figure 1 shows the components and the trust boundaries.

```mermaid
flowchart LR
    user(["User"])
    paper[/"Recovery key on paper"/]

    subgraph TB1["Trust boundary 1: application process"]
        ui["UI layer<br/>command prompt (REPL)"]
        sess["Session<br/>unlocked vault, ownership check"]
        um["User management<br/>register, login, passwd, recover"]
        crypto["Encryption module<br/>Argon2id, HKDF, AES-256-GCM, locked key buffers"]
        store["Storage layer<br/>allow-listed names, owner-only, atomic writes"]
        audit["Audit log<br/>allow-listed fields, no secrets"]
    end

    subgraph TB2["Trust boundary 2: file system (untrusted)"]
        idx[("users.json")]
        vault[("vault-ID.json<br/>one per user")]
        logf[("audit.log")]
    end

    subgraph TB3["Trust boundary 3: OS services"]
        clip["Clipboard"]
    end

    user -- "master password, commands" --> ui
    paper -. "recovery key (typed)" .-> ui
    ui --> sess
    ui --> um
    um --> crypto
    um --> store
    sess --> crypto
    sess --> store
    um --> audit
    sess --> audit
    audit --> store
    store <--> idx
    store <--> vault
    store --> logf
    ui -- "copied password, cleared after 20 s" --> clip
```

Figure 1. Components, data flow and trust boundaries.

Table 3 gives the task of each component and the Python modules that implement it.

Table 3. Components and modules.

| Component | Modules | Task | Holds secrets? |
|---|---|---|---|
| UI layer | `cli.py`, `text.py`, `clipboard.py`, `autolock.py` | Reads commands and masked input, prints sanitized output, clears the clipboard, drives the auto-lock | The master password, for a short time |
| Session | `session.py`, `entries.py` | Holds the unlocked vault, checks ownership before every operation, saves every change at once | The DEK while unlocked |
| User management | `users.py`, `policy.py` | Registration, login with a delay after failures, password change, recovery | The password and the KEK, for a short time |
| Encryption module | `crypto.py`, `secrets_gen.py`, `vaultfile.py`, `memory.py` | Key derivation, AEAD, DEK wrap and unwrap, strict vault format, locked key buffers, process hardening | Keys, only during a call |
| Storage layer | `storage.py`, `fsperm.py` | The only code that touches the disk | Only ciphertext |
| Audit log | `audit.py` | Writes key events as JSON lines | Never |

There are four trust boundaries. The first is between the user and the process: all input is
untrusted. The second is between the process and the file system: another user, malware or a
backup tool can read, copy, replace or roll back files. The third is between the process and
operating system services such as the clipboard. The fourth is between users of the program: one
user must never reach the vault of another user.

### 2.3 Language and libraries

The program uses Python 3.12 or later. The author knows Python much better than C, and unfamiliar
code is a common source of errors. Python also removes whole classes of C weaknesses: buffer
overflows, use after free, integer overflow before an allocation, and format-string attacks.

The program uses few dependencies, and each one has a clear reason:

- `cryptography` (pyca) [10] for Argon2id, HKDF and AES-GCM. The project implements no
  cryptographic primitive itself. Version 47 or later is necessary, because it can write a key
  into a buffer that the caller gives (Section 2.7).
- `pywin32` on Windows, for owner-only access control lists and for a clipboard copy that stays out
  of the clipboard history. The standard library cannot do either of these on Windows.
- The standard library: `secrets` [8] for random values, `getpass` [9] for masked input, `json`,
  `os`, `hmac`, and `ctypes` for the memory functions of the operating system.
- The SecLists list of the 10 000 most common passwords [18], shipped as a data file.

All dependency versions are pinned with SHA-256 hashes, and the installation uses
`pip --require-hashes`.

### 2.4 Encryption module

The vault uses envelope encryption, the same pattern as cloud key management services and LUKS key
slots [41]. A random data key (DEK) encrypts the vault body. The DEK is stored only in wrapped form,
encrypted under two key encryption keys (KEKs). Figure 2 shows the key hierarchy.

```mermaid
flowchart LR
    pw["Master password"] -- "Argon2id (salt, 64 MiB, t=3, p=4)" --> kekpw["KEK_pw"]
    rk["Recovery key<br/>160 random bits"] -- "HKDF-SHA256 (salt, label)" --> kekrk["KEK_rk"]
    kekpw -- "AES-256-GCM wrap" --> dek["DEK<br/>256 random bits"]
    kekrk -- "AES-256-GCM wrap" --> dek
    dek -- "AES-256-GCM" --> body["Vault body<br/>entries + counter"]
```

Figure 2. Key hierarchy.

Table 4 gives each cryptographic choice and the threat it answers. DESIGN.md §4 gives the full
reasons.

Table 4. Cryptographic choices.

| Element | Choice | Reason |
|---|---|---|
| Password KDF | Argon2id, 64 MiB memory, 3 iterations, 4 lanes, 16-byte random salt (the second recommended profile of RFC 9106 [1]) | Slow and memory-hard, so offline guessing on GPUs is expensive (T1). The salt stops precomputed tables. The settings are above the OWASP minimum of 19 MiB, 2 iterations, 1 lane [5] |
| Parameter limits | A floor (the values above) and a ceiling (1 GiB, 64 iterations, 16 lanes), both constants in the code | An edited header cannot make guessing cheaper, and cannot make the program use all memory before the check fails (T7) |
| DEK | 256 random bits from the operating system CSPRNG, written straight into a locked buffer | Independent of the password, so a password change only wraps the DEK again |
| Encryption | AES-256-GCM [3] for the body and for each wrapped DEK | Confidentiality and integrity: a change of one byte makes decryption fail (T6, T7) |
| Nonces | A new random 96-bit nonce for each encryption | A nonce must never repeat under one key. The safe limit of about 2^32 random nonces per key [3] is far above the number of saves |
| Associated data | Format version, vault ID and username in all three encryptions; each wrapped DEK also binds its own KDF inputs | A vault copied into the place of another user fails to decrypt (T8). Changed KDF inputs fail too (T7) |
| Recovery key | 160 random bits, shown once as 32 Base32 characters [29]; HKDF-SHA256 [2] with a fixed label | It is already high-entropy, so a slow KDF is not necessary. Base32 has no 0, 1, 8 or 9, which are easy to misread on paper |
| Login check | No password hash is stored. The password is correct if its KEK unwraps the DEK | There is no second target on disk, and every failure looks the same (T4) |
| Password generator | `secrets.choice` over 90 characters, 20 characters by default (about 130 bits) | Not predictable (T20). A candidate without each character class is drawn again, so all allowed passwords stay equally likely |

The brief asks for a master password "stored securely with a hashing method such as bcrypt" [23].
yunarpass stores nothing derived from the master password, not even a hash. Argon2id is a password
hashing function like bcrypt, and it won the Password Hashing Competition [24]. It is memory-hard:
it uses 64 MiB for each guess here, while bcrypt uses about 4 KiB. OWASP gives Argon2id as the first
choice for password storage [5]. A stored bcrypt hash would also give a thief a second and weaker
target next to the vault.

All cryptographic errors raise one exception type without detail. A caller cannot tell a wrong
password from a changed file (T4, T7, T8).

**Vault file format.** The vault file is UTF-8 JSON. The header holds the format version, the vault
ID, the username, the Argon2id parameters and salt, the two wrapped DEKs and the encrypted body. The
parser is strict and refuses bad input before any cryptography runs:

- unknown, missing or duplicate fields (plain `json.loads` silently keeps the last of two);
- wrong types, also a JSON `true` where the format expects a number;
- Base64 that is not canonical or has the wrong length;
- KDF parameters outside the floor and the ceiling;
- a vault ID that is not 32 lowercase hex digits, or a username off the allow-list;
- files larger than 8 MiB.

Error messages name the rule that failed, never the value found. The decrypted body is JSON too, and
the program checks every entry again when it opens a vault.

### 2.5 Storage layer

The storage layer is the only code that reads or writes the data directory. It applies the secure
file input and output rules of the course [21]:

- **No path from user input.** File names come from a fixed allow-list: `users.json`,
  `vault-<32 hex>.json`, `audit.log` and their backups. A vault file is named after a random ID,
  never after the username. A username therefore cannot cause path traversal (CWE-22 [11]).
- **The data directory.** It is `~/.yunarpass` or the absolute path in `YUNARPASS_HOME`. The program
  refuses a relative path or a path with `..`. A command-line argument can never set it.
- **Links refused.** A read refuses symbolic links, Windows junctions and other reparse points, and
  files with a second hard link (CWE-59 [12]).
- **No TOCTOU race.** A read does `lstat`, then `open`, then `fstat`, and compares the device and
  inode numbers. If another process swaps the file between the check and the open, the read fails
  (CWE-367 [13]). The audit log is opened for appending with the same pattern.
- **Owner-only permissions at creation.** On POSIX, files get mode 0600 and the directory 0700. On
  Windows, `os.chmod` cannot restrict reads, so the program uses `pywin32` to create each file with
  a protected ACL. The ACL grants access to the current user only. The file is never readable by
  others, not even for a moment.
- **Checks on use.** At startup the program checks the directory, and it checks each file when it
  opens it. It refuses, and does not repair, anything that belongs to another user or gives access
  to another user.
- **Atomic writes.** A save writes a private temporary file in the same directory, flushes it,
  calls `fsync`, and renames it over the old file. On POSIX the directory is synced too; on Windows
  the rename uses `MOVEFILE_WRITE_THROUGH`. A crash leaves the old file or the new file, never half
  of a file. The previous version stays as a `.bak` file.
- **Size limits.** The program refuses data files larger than 8 MiB, so a planted large file cannot
  use all memory. The audit log has a limit of 1 MiB.

Every error of the storage layer has a fixed message without a path (CWE-209 [16]).

### 2.6 User management, session and access control

**Registration.** The program checks the username first: 3 to 32 characters from `a-z`, `0-9`, `_`
and `-`. Then it checks the master password policy: 15 to 1024 characters after Unicode
normalization (NFC), no control characters, and not in the list of the 10 000 most common
passwords, without regard to case. This follows NIST SP 800-63B-4 [4]: at least 15 characters for a
password that is the only factor, a blocklist, and no composition rules. The program then makes a
new DEK, both wrapped copies and an empty body. It writes the vault file first and `users.json`
second, so a crash cannot leave an account without a vault.

**Login.** An unknown username, a wrong password and a damaged or swapped vault all give the same
message, `Login failed.` The program also runs Argon2id for an unknown username, so the time does
not show if the account exists (T4). After each failure the next attempt waits longer: 1 s, then
2, 4 and up to 32 s (T2). Ctrl-C during the wait does not let the next attempt start sooner.

**Session.** A successful login gives a `Session` object. It holds the DEK and the decrypted
entries until the vault locks. The session saves every change at once: it increments a counter
in the body, encrypts the body under a new nonce and replaces the file atomically. Before each save
it reads the file again. If another session saved in the meantime, it refuses the save and does not
overwrite the other change (T28). The counter appears after each login, so the user can see when
an older copy of the vault was put back (T9).

Entries have a random 128-bit ID. The interface shows a short form of the ID, and commands accept a
name or an ID. Two entries can have the same name; `edit` and `rm` refuse an ambiguous name, and
`rm` asks the user to type `yes` (T29).

**Per-user access control.** Each user is separated from the other users in three layers:

1. **Cryptography.** Each vault has its own DEK, and the username is part of the associated data of
   every encryption. The password of one user cannot decrypt the vault of another user (T8).
2. **Capability.** The interface can reach entries only through the `Session` object that a
   successful login returns. No function takes a username and an entry ID from the caller.
3. **An explicit check on every record operation** (T30). Before each operation (list, find, show,
   copy, add, edit, remove, password change), the session checks, deny by default, that:
   - the session is still open;
   - `users.json` still maps this account to this vault;
   - the vault header names this account.

Any error during the check counts as a refusal. A refusal raises `AccessDeniedError` with a generic
message, closes the session, overwrites the DEK with zeros and writes `access.denied` to the audit
log. The prompt then returns to the login state. The session looks up entry IDs only in its own
vault, so an entry ID from the vault of another user gives the same message as an ID that does not
exist: a session cannot learn whether that entry exists. `Accounts` gives the session its ownership
check, so the session does not parse `users.json` itself. This follows the "never trust, always
verify" rule of the lecture on protecting secret information [41].

**Password change and recovery.** `passwd` needs the current password, with the same delay as a
failed login. It wraps the same DEK under a key from the new password and a new salt; the body is not
encrypted again. `recover` needs the recovery key. After it unwraps the DEK, it wraps the DEK again
under the new password and under a new random recovery key. The old password and the old key then
no longer open the vault (T5).

### 2.7 Memory management

The brief asks that sensitive data "must be wiped from memory immediately after use", with "secure
allocation and deallocation practices to prevent leaks and data remnants" [23]. Python makes this
hard. A `str` or `bytes` object is immutable, the interpreter can copy it, and the garbage collector
decides when it frees the memory (CWE-316 [17]). The project therefore controls three things: where
key material lives, whether it can reach the disk, and how long it lives.

**Keys in buffers that the program controls.** The module `memory.py` gives `SecretBuffer`, a
`bytearray` for key material:

- **Secure allocation.** The program locks the memory pages of the buffer in RAM, with
  `VirtualLock` on Windows [25] and `mlock` on POSIX [26]. The operating system then does not write
  the key to the pagefile or to swap (T14). This is best effort: if the operating system refuses,
  the buffer still works.
- **Pinned.** A `ctypes` view of the buffer stays open while the buffer lives. Python then refuses to
  grow or move it, so no copy of the key stays at an old address.
- **Secure deallocation.** `wipe()` overwrites the buffer with zeros through `memset` and then
  unlocks it. The module counts the buffers on each page, because two buffers can share a page and
  the operating system does not count nested locks. The garbage collector wipes a buffer that a
  caller forgot.
- **No accidental copies.** The `repr` of a buffer shows only its length, and the buffer refuses to
  be copied or pickled.

Every key lives in a `SecretBuffer`: the KEK, the recovery KEK, the DEK and a new recovery key. The
`cryptography` library writes the KDF output and the unwrapped DEK straight into the buffer
(`derive_into`, `decrypt_into`). A new DEK goes from the operating system CSPRNG (`BCryptGenRandom`
on Windows, `/dev/urandom` elsewhere) straight into its buffer, without a `bytes` copy. The program
wipes the buffers at these times:

- the KEK right after it unwraps the DEK;
- a DEK whose unwrap fails, at once, so no unverified plaintext stays;
- the DEK of a session on `lock`, on auto-lock after five minutes, on `quit`, on Ctrl-C, at the end
  of input and after an access refusal.

The session holds a lock that `close()` shares with every use of the DEK. Without it, the auto-lock
timer could zero the DEK in the middle of a save, and the program would then seal the vault under a
key of zeros. That would destroy the vault.

**The C boundary.** `ctypes` is the one place where Python code passes lengths to C. A C integer has
a fixed width, and `ctypes` silently cuts a Python integer that is too large: a Windows `ULONG` keeps
only 32 bits. This is the integer truncation of the Integer Security lecture and of CVE-2025-27363,
where a wrapped length gave a heap buffer that was too small [34], [36]. The program therefore
checks both bounds of every length before the call, and a `SecretBuffer` has an upper size limit.

**Process hardening.** At startup the program switches off core dumps (`RLIMIT_CORE` = 0, hard limit
too). On Linux it also makes the process not dumpable with `prctl` [26], which also stops other
processes of the same user from attaching to it with `ptrace`. On Windows it switches off the crash
dialog and report with `SetErrorMode`. It also switches off Python's fault handler, so a crash does
not print a traceback with paths and code lines. A crash therefore does not write the memory of the
program to a file.

**Short lifetimes for what the program cannot wipe.** The master password comes from `getpass` as a
`str`. The program passes it to the KDF and then deletes its reference at once. The interface never
receives a stored password: the views of an entry have no password field. A password goes from the
entry directly to the clipboard. The decrypted entries are ordinary Python objects. The program
drops them on lock, but it cannot overwrite them. Section 3.3 lists this as a residual risk.

### 2.8 Input validation and sanitization

The program validates input at the boundary and uses allow-lists, not deny-lists [22]. Table 5
gives the rules.

Table 5. Input rules.

| Input | Rule |
|---|---|
| Command line | At most 256 characters; the command must be on the allow-list of the current state |
| Program arguments | Only `--version` and `--help`; any other argument is refused and not printed back |
| Username | 3 to 32 characters from `a-z 0-9 _ -`, starting with a letter or a digit |
| Master password | 15 to 1024 characters after NFC; no control characters, separators, lone surrogates or bidirectional controls; not one of the 10 000 most common |
| Recovery key | 32 Base32 characters; case, spaces and dashes are ignored; anything else is refused |
| Entry name | 1 to 64 characters from `A-Z a-z 0-9 . _ @ -`, starting with a letter or a digit |
| Entry username, password, URL, notes | At most 256, 1 to 1024, 2048 and 4096 characters; no control characters, line separators, lone surrogates or bidirectional controls (a line break is allowed in the notes) |
| Name or ID reference | An entry name, or 6 to 32 hex characters that start an entry ID |
| `gen` length | A number from 12 to 128 |
| `rm` confirmation | Exactly `yes`, in any case; anything else deletes nothing |
| `YUNARPASS_HOME` | An absolute path without `..` and without NUL |
| Numbers in files | Both bounds checked; a JSON `true` is not a number; the counter stays below 2^63 |
| Files | Parsed strictly, as Section 2.4 describes |

**Output sanitization.** Every line that the program prints goes through `sanitize()`. This function
removes terminal escape sequences, control characters, Unicode line separators, lone surrogates and
bidirectional controls. Text from a user or a file therefore cannot clear the screen, move the
cursor, change the window title or hide its real content (T19).

**No injection paths.** The program never runs a shell. On Linux and macOS the clipboard tools run
from a fixed system directory, with an argument list and the text on standard input. User text never
becomes a format string, a file path or a command: every output template is a constant, and user
text is only an argument, as the rule FIO30-C of the format-string lectures asks [38], [39]. An
unknown command is not printed back, because it can be a password that the user typed at the wrong
prompt.

**Edge-case tests.** A separate test module, `test_validation.py`, tests the edge cases of every
input in Table 5 in one place: an empty value, the shortest and the longest allowed value, one
character over the limit, a wrong type, NUL and other control characters, escape sequences,
bidirectional controls, lone surrogates, different Unicode normalization forms, spaces around the
value and format-string lookalikes such as `{0}`, `%s` and `%n`. These tests found two gaps, which
Section 3.5 describes.

### 2.9 User interface

The interface is a command prompt (REPL). It is a small loop of its own and not the standard
`cmd.Cmd`. The defaults of `cmd.Cmd` do not fit a password manager: an empty line repeats the last
command, and an unknown command is printed back.

The interface follows these rules:

- **Passwords are never printed.** `show` always prints `********` with a fixed length. `copy` puts a
  stored password on the clipboard, and `gen` puts a new password on the clipboard or into the entry.
  The only secret that the program prints is the recovery key, once, because the user must write it
  down (T25).
- **Secrets come only from masked prompts.** No command takes a secret as an argument, so a secret
  cannot go into the shell history or the process list (T3, T16).
- **The clipboard is cleared after 20 seconds**, and also on lock and on exit, but only if it still
  holds our copy. To recognize the copy, the program keeps an HMAC of it under a new key, not the
  password itself, and compares in constant time. On Windows the copy carries the formats that keep
  it out of the Win+V history and the cloud clipboard [27] (T18).
- **Auto-lock after 5 minutes without input.** The program measures idle time on the monotonic clock
  and on the wall clock, because some systems stop the monotonic clock during sleep. Input that
  comes after the timeout locks the vault first, and the program does not run that line (T15).

### 2.10 Logging and error handling

**Structured audit log.** The module `audit.py` writes each key event as one JSON line in
`audit.log` in the data directory, as the OWASP Logging Cheat Sheet recommends [6]. Each line has
the UTC time, the event, the outcome and only the fields that this event allows. Table 6 gives the
events. For example:

```
{"time": "2026-11-27T15:02:09Z", "event": "login", "outcome": "success", "user": "alice"}
```

Table 6. Audit log events.

| Event | When | Fields besides time, event and outcome |
|---|---|---|
| `register` | An account is created | username |
| `login` | A login succeeds or fails | username, only for an existing account |
| `lock` | The vault locks | username; reason: command, auto-lock, exit, error or not-owner |
| `passwd` | A master password change succeeds or fails | username |
| `recover` | A recovery succeeds or fails | username, only for an existing account |
| `entry.add`, `entry.edit`, `entry.rm` | An entry changes, or the save fails | username, entry ID, save counter |
| `entry.copy` | A password goes to the clipboard | username, entry ID |
| `access.denied` | An ownership check fails | username, reason |
| `error` | An unexpected error | the class name of the exception |

**No secrets in the log (CWE-532 [14]).** The logger accepts only events and fields from an
allow-list, and it checks every value. A value that fails its check is refused, and nothing is
written:

- A username appears only if it is on the username allow-list and has an account. A user who types
  the password into the username field therefore never puts the password into the log.
- Entry IDs are random hex values and say nothing about the entry.
- A reason comes from a fixed set, and an error is only a class name.

There is no free-text field, so there is no place for a password, a recovery key, a key, an entry
name, an entry username, a URL or a note. Every line is ASCII JSON, so a value cannot add a line
break or a fake entry to the log (CWE-117 [15]). A test runs a scripted session with every command
and then searches the log for each secret that it typed: it finds none.

Python's `logging` module is not used here. Its default error handler prints a traceback to the
terminal, and its `%`-style messages invite user data into a format string.

**The log file.** The storage layer writes the log like every other data file: owner-only, with
links and hard links refused, and opened before it is checked. At 1 MiB the program renames it to
`audit.log.1`. A failed log write never stops a command and never prints a message, because the
message could show a path.

**Secure error handling.** The Secure Error Handling lecture [40] asks for generic messages to the
user, details only in a protected log, and no stack traces (CWE-209 [16]). yunarpass follows this:

- Only errors with fixed messages, written for the user, show their own text. Any other error gives
  one generic message: "Something went wrong and the command did not complete."
- The log records only the class name of the exception, never its message or a traceback, because
  a message can contain a path or a value [30].
- The program replaces `threading.excepthook` and `sys.unraisablehook`. An error on the auto-lock or
  the clipboard timer thread therefore cannot print a traceback on the terminal.
- One message for every login failure removes a side channel (T4).
- A save that would overwrite a newer version is refused, never repeated with old data (T28).

### 2.11 Build, checks and supply chain

The repository uses one GitHub issue for each unit of work and small commits. A CI pipeline in
GitHub Actions has these jobs:

- `ruff` (lint), `mypy` in strict mode (types) and `bandit` [31] (security static analysis);
- `pip-audit` [32], which looks for known vulnerabilities in the pinned dependencies;
- `gitleaks` [33], which looks for secrets in every commit of the history;
- `pytest` on Windows and Ubuntu, with Python 3.12 and 3.14, with a branch coverage floor of 80%;
- a job that follows the README install steps on clean Windows and Linux machines;
- a job that builds `yunarpass.exe` with PyInstaller and tests it, and a release job that publishes
  it with its SHA-256 and a build-provenance attestation.

The CI actions are pinned to a commit hash, not to a tag that can move (T23). The workflow has
read-only permissions by default. The script `scripts/check.ps1` runs the same checks on the
developer's computer before a push, in the spirit of "shift left" from the DevSecOps lecture [43].
The GitHub pipeline was paused at Checkpoint 3, and the local script ran every check instead.

---

## 3 Security analysis

### 3.1 Method

The threat model follows the steps of the course [20]: list the assets, describe the architecture,
divide it into components and trust boundaries, then find, document and rate the threats. Each
threat is a misuse case [7]. A misuse case *threatens* a use case, and a use case, such as a
security function of the program, *mitigates* a misuse case.

There are four misusers:

- **M1, the thief**, has a copy of the files and unlimited offline time.
- **M2, the local user**, is another person or account on the same computer.
- **M3, malware**, runs as the same operating system user.
- **M4, the onlooker**, can see the screen or the paper recovery key.

The risk of each threat is its likelihood (low, medium, high) times its impact. The model has 28
threats (T1–T25 and T28–T30). T21 and T22 apply only to the TOTP and SSH features, which are not in
this version.

### 3.2 Threats and mitigations

Table 7 gives a summary. DESIGN.md §3 gives the full table with ratings, and DESIGN.md §7 maps each
threat to the code and the tests.

Table 7. Main threats and their mitigations.

| Threat | Misuser | Risk | Mitigation |
|---|---|---|---|
| T1 Offline brute force of the master password | M1 | High | Argon2id with a fixed floor; 15-character minimum and a blocklist |
| T2 Online guessing at the prompt | M2 | Medium | KDF cost per attempt; delay from 1 s, doubling up to 32 s |
| T3 Password seen while typed | M4 | Low | Masked input; unknown commands are not echoed |
| T4 Usernames found from errors or timing | M2 | Low | One generic error; the KDF runs for unknown users too |
| T5 Recovery key stolen | M4 | Medium | High-entropy key shown once; using it replaces the key and the password |
| T6 Vault read from disk or a backup | M1 | High | AES-256-GCM over the whole body; no plaintext on disk |
| T7 Header changed, for example weaker KDF settings | M1, M2 | Medium | KDF inputs in the AAD; floor and ceiling checked at load |
| T8 Vaults swapped between users | M2 | Medium | Username and vault ID in every AAD; `users.json` checked against the vault |
| T9 Rollback to an older vault | M1, M2 | Low | Encrypted save counter, shown after login |
| T10 Crash during a save | — | Medium | Atomic write, `fsync`, `.bak` copy |
| T11 Path traversal, links | M2 | Medium | Random file names, allow-lists, lstat-open-fstat, links refused |
| T12 Other users read the files | M2 | Low | Owner-only mode or ACL at creation; checked on use |
| T13 Secrets read from process memory | M3 | Medium | Keys in locked, pinned buffers that are zeroed; short lifetimes |
| T14 Secrets in swap or a crash dump | M1 | Low | Locked key buffers; core dumps and fault tracebacks off |
| T15 Unattended unlocked session | M2, M4 | Medium | `lock` and auto-lock after 5 minutes |
| T16 Secrets in shell history | M2, M3 | Medium | Secrets only at masked prompts |
| T17 Secrets in logs or errors | M2 | Medium | Generic errors; audit log with allow-listed fields only |
| T18 Clipboard read | M3 | Medium | Cleared after 20 s; kept out of the Windows history |
| T19 Malicious input, escape sequences | M2 | Low | Allow-lists, length limits, output sanitizer, strict parsers |
| T20 Predictable generated passwords | — | High if present | `secrets` CSPRNG only |
| T23 Malicious dependency | — | Medium | Few dependencies, pinned with hashes, audited |
| T24 Changed installation | M2, M3 | Medium | Hash-checked install; release checksums and attestation |
| T25 Password read from the screen | M4, M3 | Medium | Passwords never printed |
| T28 Two sessions overwrite saves | — | Low | The file is read again before each save |
| T29 Wrong one of two similar entries | — | Low | Random IDs; ambiguous names refused; `rm` asks for `yes` |
| T30 Session used after its account lost the vault; another user's entries | M2 | Low | Ownership checked before every record operation, deny by default |

### 3.3 Residual risks

Some risks stay after the mitigations. The project accepts them and documents them. Table 8 gives the
main ones.

Table 8. Accepted residual risks.

| Risk | Why it stays |
|---|---|
| A weak but allowed master password (T1) | The policy cannot measure every weak password; Argon2id only makes each guess expensive |
| The login delay starts again after a restart (T2) | The delay is in memory. Each attempt still costs one Argon2id run, which nobody can skip |
| The recovery key alone opens the vault (T5) | A deliberate trade of confidentiality for availability; it stays in the terminal scrollback after it is shown |
| A rollback of every file at once (T9) | Not detectable without a trusted store outside the computer; the counter only helps the user notice |
| The master password and the decrypted entries are Python `str` objects (T13) | Python cannot overwrite them; the program limits their lifetime only. The library can also keep internal copies of keys |
| Memory locking can fail (T14) | If the operating system refuses the lock, the key buffer still works, unlocked. Python strings can still be paged out |
| Malware that runs as the same user (T13, T18) | It can read the clipboard in the 20 s and, on Windows, the process memory. This is outside the assumptions of the model |
| Two saves at the same moment (T28) | The check and the write are two steps; the overwritten version stays in `.bak` |
| A change of `users.json` between the check and the operation (T30) | One more operation can complete, on data that the user could already read |
| An old copy of the vault opens with an old password after `passwd` | `passwd` keeps the DEK, so a password change is fast and cannot half-complete |

### 3.4 Testing

The tests are the evidence for each mitigation. Most security tests are negative tests: they show
what the program must *not* do, as the Secure Software Testing and Analysis lecture asks [42]. They
show that the program refuses bad input, a bad file or a foreign session, not only that it works
with good input.

Table 9 gives the test suite by area.

Table 9. Test suite by area (test functions; parametrized tests run several times).

| Area | Test modules | Functions | Examples |
|---|---|---|---|
| Cryptography | `test_crypto.py` | 28 | Known-answer tests from RFC 9106 and RFC 5869; a changed bit, nonce or AAD fails; parameters outside the limits are refused |
| Vault format | `test_vaultfile.py` | 38 | Duplicate keys, wrong types and non-canonical Base64 are refused; weakened KDF settings fail before the KDF runs; no entry text in the file |
| Storage | `test_storage.py`, `test_fsperm.py` | 52 | Symlinks, junctions and hard links refused; a file swapped between check and open is refused; a crash at each step leaves a complete file; ACL and mode checks |
| Accounts | `test_users.py`, `test_policy.py` | 58 | Every failed login looks the same and costs one KDF run; the delay grows and has a cap; a swapped vault does not open |
| Session and entries | `test_session.py`, `test_entries.py` | 50 | The DEK is zero after close; a save by another session is not overwritten; views have no password field |
| Access control | `test_access.py` | 6 | Two users in one data directory; every operation refused once the account no longer owns the vault, with the DEK zeroed |
| Memory | `test_memory.py` | 29 | Buffers locked, pinned and zeroed; every KEK zero after login, `passwd` and `recover`; crash dumps off in a child process; lengths out of range never reach the OS call |
| Audit log | `test_audit.py` | 17 | Each event takes only its fields; values off the allow-list refused; links and open permissions refused; rotation; thread errors print nothing |
| Input validation | `test_validation.py` | 39 | Every input of Table 5 at and beyond its limits; no shell, no `eval`, no format string |
| Fuzzing | `test_fuzz.py` | 7 | 2000 seeded mutations per parser: each one raises only its own documented error |
| Interface | `test_cli.py`, `test_text.py`, `test_clipboard.py`, `test_autolock.py` | 151 | No password is ever printed; every printed line is sanitized; a full scripted session leaves no secret in the log; auto-lock after sleep |
| Other | `test_secrets_gen.py`, `test_smoke.py` | 19 | The generator never imports `random`; every class can appear in every position |

**Results.** On 27 November 2026 the suite had 494 test functions. With their parameters, 1351
tests ran on Windows 11 with Python 3.14: 1347 passed, and 4 were skipped because they apply only to
Linux or macOS. Branch coverage of this one run was 95% (1975 statements, 426 branches); the code
that runs only on Linux counts as not covered on Windows. At Checkpoint 2 the same code paths also
ran on Ubuntu with Python 3.12 and 3.14 in CI, with 99% coverage over all runs together.

**Fuzz testing.** `test_fuzz.py` applies mutation fuzzing [42] to every parser of untrusted data:
the vault file, the body, `users.json`, an entry, the recovery key, the output sanitizer and the
audit line. It flips bits, deletes and repeats ranges, inserts random bytes, cuts the end, and
changes the types of JSON values. A fixed seed keeps every run the same, so a failure can always be
repeated. In 14 000 cases each parser raised only its own documented error. A planted bug was found
at case 49, which shows that the fuzzer works.

**Static analysis and other checks.** Table 10 gives the other automated checks.

Table 10. Static analysis and supply chain checks.

| Tool | What it finds | Result |
|---|---|---|
| `ruff` | Lint errors and risky patterns, including the `flake8-bandit` rules | No findings |
| `mypy --strict` | Type errors, also in platform-specific code | No findings |
| `bandit` | Common security weaknesses in Python, such as `random` for secrets, `shell=True`, unsafe deserialization | No findings |
| `pip-audit` | Known vulnerabilities in the pinned dependencies | One finding: GHSA-xmj3-9gf7-h52w in `setuptools` 84.0.0 [44]. Fixed by an update to 84.2.1 |
| `gitleaks` | Secrets in any commit | No findings in CI; a planted fake secret in a test pull request made the job fail, as expected |

**Manual checks.** A CI runner has no desktop, so the Windows clipboard was checked by hand on
Windows 11: the copy pastes, it is not in the Win+V history, and it is gone after 20 s. The README
install steps were followed on a fresh clone. The demo script in PROGRESS.md shows each security
function in about ten minutes, including a header with weakened KDF settings that fails to log in.

### 3.5 Problems found and fixed during development

The threat model, the tests and the review against the course material found these problems before
they reached a release:

1. **No ceiling for the KDF parameters (T7).** The first design had only a floor. An edited header
   could then ask for terabytes of memory, and the program would try before the tag check could
   fail. The fix added a ceiling (DESIGN.md §6, D8).
2. **A contradiction in the associated data (T7, T8).** The design bound the whole header into all
   three encryptions, but a password change also needed to keep the recovery copy unchanged. Both
   cannot be true. The fix binds the identity into all three, and each wrapped DEK binds only its
   own KDF inputs (D10).
3. **The auto-lock timer and a save (T13).** The timer runs on another thread. If it zeroed the DEK
   during a save, the vault would be sealed under a key of zeros and lost. The fix is a lock that
   `close()` shares with every use of the DEK (D14).
4. **Sleep and the monotonic clock (T15).** On some systems the monotonic clock stops while the
   computer sleeps, so a laptop could wake up unlocked. The fix also measures the wall clock.
5. **Two sessions and lost changes (T28).** Two prompts of the same account could overwrite each
   other. The fix reads the file again before each save and refuses the save if it changed.
6. **Duplicate JSON keys and booleans (T7, T19).** Python's `json.loads` keeps the last of two equal
   keys, and `True` is an `int` in Python. The parser refuses duplicate keys, and the number checks
   refuse booleans.
7. **Passwords on the screen (T25).** The first plan printed generated passwords and had
   `show --reveal`. The brief forbids cleartext passwords on the screen, so `copy` moved forward and
   both printing paths were removed (D1–D3).
8. **Unsafe characters in the master password (T19).** The validation tests showed that the master
   password accepted control characters and lone surrogates, which entry fields refuse. A lone
   surrogate cannot be encoded for Argon2id, so `register` ended in the generic error. The policy
   now refuses them (D18).
9. **Emoji at a masked prompt on Windows (T19).** Windows `getpass` reads one UTF-16 unit at a time,
   so an emoji arrives as two lone surrogates, which fix 8 would refuse. The prompt now joins each
   surrogate pair (D19).
10. **A length cut at the C boundary (T13).** A review against the Integer Security lecture found
    that a length passed through `ctypes` to `BCryptGenRandom` had no explicit bound. Both bounds
    are now checked first (D23).
11. **A loop that could spin (T17).** Code inspection, from the checklist of the testing lecture
    ("will every loop eventually terminate?"), found that the log's write loop would run forever if a
    write made no progress. It now stops with an error (D23).
12. **A vulnerable build dependency (T23).** `pip-audit` reported an advisory for the pinned
    `setuptools` 84.0.0. The lock files were compiled again with 84.2.1 (D23).
13. **A short minimum length (T1).** The design used 12 characters. The NIST rule from the lecture on
    protecting secret information asks for 15 when the password is the only factor, so the minimum
    is now 15 (D22).

---

## 4 Conclusion

### 4.1 Results

Table 11 compares the requirements of the brief with the result.

Table 11. Requirements and results.

| Requirement [23] | Result |
|---|---|
| Strong encryption; add, show, change and delete credentials | AES-256-GCM envelope encryption; all four operations, each saved atomically |
| Master password never in plaintext | Nothing derived from it is stored; Argon2id and the AES-GCM tag check the login |
| Wipe sensitive data from memory; secure allocation and release | Keys in buffers that are locked in RAM, pinned and zeroed; core dumps off; residual risk for Python strings |
| Validate all input | Allow-lists and limits for every input; strict file parsers; output sanitizer; edge-case and fuzz tests |
| Simple interface that never shows passwords | Command prompt; passwords only masked or on the clipboard |
| Per-user ownership on every record operation | Cryptographic separation and an explicit check before each operation, deny by default |
| Secure errors; structured logs without secrets | Generic messages; JSON audit log with allow-listed fields only |
| Test cases and results | 494 test functions (1351 tests), 95% branch coverage on Windows; static analysis, dependency audit, fuzzing |

### 4.2 Lessons learned

- **The threat model guides the code.** Each design decision traces back to a threat. When a
  decision had no threat behind it, it was often unnecessary. When a threat had no test, the
  mitigation was often incomplete.
- **Allow-lists are simpler than deny-lists.** It is easy to say what a valid entry name is. It is
  hard to list every dangerous character. The same rule works for file names, commands and log
  fields.
- **Fail securely and do not repair.** The program refuses a file with wrong permissions, an
  unknown field, a second hard link or a session whose account changed. Silent repair would hide an
  attack.
- **Use standard cryptography correctly.** The difficult parts were not the algorithms. They were the
  nonces, the associated data, the parameter limits and the order of operations.
- **Memory-safe languages remove some problems and add others.** Python removes buffer overflows,
  but it makes reliable erasure of secrets impossible, and `ctypes` brings C integer rules back.
- **Tests are evidence.** A claim in the design is only true when a test shows it, on each
  operating system.

### 4.3 Challenges

- **Secure memory in Python.** The main challenge. The solution writes keys directly into locked
  buffers that the program controls, and keeps every other secret alive as briefly as possible. The
  report documents what stays.
- **Windows file permissions.** `os.chmod` cannot protect a file on Windows, and Windows has no
  `O_NOFOLLOW`. The project had to build protected ACLs at creation and detect reparse points.
- **Concurrency.** The auto-lock timer, the clipboard timer and two sessions of one account created
  race conditions. Each one needed its own fix and test.
- **Two operating systems.** Each code path for Windows or POSIX needed tests that run only on that
  system, and the coverage of both runs had to be combined.
- **Time.** The work was not spread evenly over the semester. Checkpoint 3 was built in a short
  period, so scope was reduced to the requirements of the brief.

### 4.4 Future work

TOTP secrets and SSH keys (UC9, UC10) and a graphical interface were in the original design. They
are not part of this version (DESIGN.md §6, D24). None of them is a requirement of the brief, the
remaining time went to the requirements that Checkpoint 3 names, and every extra feature is more
code to secure. The core is independent of the interface, so these items can be added later. Other
possible work:

- a process memory that other processes of the same user cannot read on Windows;
- a hardware-backed key, such as the Windows TPM, to bind the vault to one computer;
- a warning at login about failed attempts since the last login, from the audit log;
- an independent security review of the code.

---

## 5 References

[1] A. Biryukov, D. Dinu, D. Khovratovich, and S. Josefsson, "Argon2 Memory-Hard Function for
Password Hashing and Proof-of-Work Applications," RFC 9106, IETF, Sep. 2021.

[2] H. Krawczyk and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF),"
RFC 5869, IETF, May 2010.

[3] M. Dworkin, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and
GMAC," NIST Special Publication 800-38D, Nov. 2007.

[4] D. Temoshok et al., "Digital Identity Guidelines: Authentication and Authenticator Management,"
NIST Special Publication 800-63B-4, Aug. 2025.

[5] OWASP Foundation, "Password Storage Cheat Sheet," OWASP Cheat Sheet Series. [Online].
Available: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html

[6] OWASP Foundation, "Logging Cheat Sheet," OWASP Cheat Sheet Series. [Online]. Available:
https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

[7] I. Alexander, "Misuse cases: use cases with hostile intent," *IEEE Software*, vol. 20, no. 1,
pp. 58–66, Jan.–Feb. 2003.

[8] Python Software Foundation, "secrets — Generate secure random numbers for managing secrets,"
Python 3 documentation. [Online]. Available: https://docs.python.org/3/library/secrets.html

[9] Python Software Foundation, "getpass — Portable password input," Python 3 documentation.
[Online]. Available: https://docs.python.org/3/library/getpass.html

[10] Python Cryptographic Authority, "cryptography" documentation. [Online]. Available:
https://cryptography.io/

[11] MITRE, "CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path
Traversal')," Common Weakness Enumeration. [Online]. Available:
https://cwe.mitre.org/data/definitions/22.html

[12] MITRE, "CWE-59: Improper Link Resolution Before File Access ('Link Following')," Common
Weakness Enumeration. [Online]. Available: https://cwe.mitre.org/data/definitions/59.html

[13] MITRE, "CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition," Common Weakness
Enumeration. [Online]. Available: https://cwe.mitre.org/data/definitions/367.html

[14] MITRE, "CWE-532: Insertion of Sensitive Information into Log File," Common Weakness
Enumeration. [Online]. Available: https://cwe.mitre.org/data/definitions/532.html

[15] MITRE, "CWE-117: Improper Output Neutralization for Logs," Common Weakness Enumeration.
[Online]. Available: https://cwe.mitre.org/data/definitions/117.html

[16] MITRE, "CWE-209: Generation of Error Message Containing Sensitive Information," Common
Weakness Enumeration. [Online]. Available: https://cwe.mitre.org/data/definitions/209.html

[17] MITRE, "CWE-316: Cleartext Storage of Sensitive Information in Memory," Common Weakness
Enumeration. [Online]. Available: https://cwe.mitre.org/data/definitions/316.html

[18] D. Miessler, J. Haddix, and contributors, "SecLists," GitHub repository. [Online]. Available:
https://github.com/danielmiessler/SecLists

[19] "Introduction to Secure Programming," ICS0022 Secure Programming, lecture slides, TalTech,
2026.

[20] "Key Concepts in Secure Programming," ICS0022 Secure Programming, lecture slides, TalTech,
2026.

[21] "Secure File I/O," ICS0022 Secure Programming, Week 3 lecture slides, TalTech, 2026.

[22] "Strings and Input Validation," ICS0022 Secure Programming, Week 4 lecture slides, TalTech,
2026.

[23] "Projects," ICS0022 Secure Programming, project brief, TalTech, 2026.

[24] "Password Hashing Competition." [Online]. Available: https://www.password-hashing.net/

[25] Microsoft, "VirtualLock function (memoryapi.h)," Microsoft Learn. [Online]. Available:
https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtuallock

[26] M. Kerrisk et al., "mlock(2)" and "prctl(2)," Linux man-pages project. [Online]. Available:
https://man7.org/linux/man-pages/man2/mlock.2.html and
https://man7.org/linux/man-pages/man2/prctl.2.html

[27] Microsoft, "Clipboard Formats," Microsoft Learn. [Online]. Available:
https://learn.microsoft.com/en-us/windows/win32/dataxchg/clipboard-formats

[28] D. McGrew, "An Interface and Algorithms for Authenticated Encryption," RFC 5116, IETF,
Jan. 2008.

[29] S. Josefsson, "The Base16, Base32, and Base64 Data Encodings," RFC 4648, IETF, Oct. 2006.

[30] OWASP Foundation, "Error Handling Cheat Sheet," OWASP Cheat Sheet Series. [Online].
Available: https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html

[31] PyCQA, "Bandit," documentation. [Online]. Available: https://bandit.readthedocs.io/

[32] Python Packaging Authority, "pip-audit," GitHub repository. [Online]. Available:
https://github.com/pypa/pip-audit

[33] Gitleaks, "gitleaks," GitHub repository. [Online]. Available:
https://github.com/gitleaks/gitleaks

[34] "Integer Security," ICS0022 Secure Programming, Week 5 lecture slides, TalTech, 2026.

[35] CISA, "Multiple RTOS (Update E)," ICS Advisory ICSA-21-119-04, 2021.

[36] "CVE-2025-27363," CVE Program. [Online]. Available:
https://www.cve.org/CVERecord?id=CVE-2025-27363

[37] "Buffer Overflow: Understanding and Preventing a Classic Security Vulnerability,"
ICS0022 Secure Programming, Week 6 lecture slides, TalTech, 2026.

[38] "Formatted Output," ICS0022 Secure Programming, Week 7 lecture slides, TalTech, 2026.

[39] scut / team teso, "Exploiting Format String Vulnerabilities," 2001.

[40] "Secure Error Handling," ICS0022 Secure Programming, Week 9 lecture slides, TalTech, 2026.

[41] "Secure Coding in Multi-User Systems – Protecting Secret Information," ICS0022 Secure
Programming, lecture slides, TalTech, 2026.

[42] "Secure Software Testing and Analysis," ICS0022 Secure Programming, Week 12 lecture slides,
TalTech, 2026.

[43] J. Manico, "Zero to DevSecOps: Security in a DevOps World," ICS0022 Secure Programming,
Week 13 lecture material, TalTech, 2026.

[44] "GHSA-xmj3-9gf7-h52w," GitHub Advisory Database. [Online]. Available:
https://github.com/advisories/GHSA-xmj3-9gf7-h52w

---

## Appendix A. Where to find the full tables

| Topic | Location |
|---|---|
| All assets | [DESIGN.md §1](DESIGN.md#1-assets) |
| Architecture, components, trust boundaries, unlock data flow | [DESIGN.md §2](DESIGN.md#2-architecture) |
| The full threat model with ratings and residual risks | [DESIGN.md §3](DESIGN.md#3-threat-model) |
| Cryptographic scheme, vault format, limits | [DESIGN.md §4](DESIGN.md#4-cryptographic-scheme-and-vault-format) |
| Changes from the design, with reasons | [DESIGN.md §6](DESIGN.md#6-as-built) |
| Each threat mapped to its code and tests | [DESIGN.md §7](DESIGN.md#7-threat--code--test-map) |
| Build, run and commands | [README.md](README.md) |
| Progress per checkpoint and the demo script | [PROGRESS.md](PROGRESS.md) |
