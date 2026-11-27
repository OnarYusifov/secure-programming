# Progress notes

One section per checkpoint of the project: what was delivered, where the evidence is, and what
changed from the plan.

## Checkpoint 1: threat model and architecture

Due 25 Sep 2026. **Done**, merged on 25 Sep 2026.

- [DESIGN.md](DESIGN.md) §1–§5: nine assets; the architecture with its components, trust
  boundaries and unlock data flow; a misuse-case threat model with 24 rated threats (T1–T24), each
  with a mitigation and its residual risk; the cryptographic scheme and vault file format; the
  choice of language and libraries.
- [README.md](README.md): scope, planned commands, build and run instructions.
- CI in GitHub Actions on every pull request and every push to `main`: `ruff`, `mypy --strict`,
  `bandit`, `pip-audit` and `pytest`, with a package skeleton for the pipeline to check.

Process: one GitHub issue per unit of work (#1–#4, #10), each closed by its own pull request
(#5–#9, #11).

## Checkpoint 2: core requirements implemented

Due 30 Oct 2026. **Core requirements done** on `main` on 11 Oct 2026. The desktop GUI that
replaces the planned TUI is still in progress (#43–#47). Tracked in the
[CP2 milestone](https://github.com/OnarYusifov/secure-programming/milestone/1).

### The brief, requirement by requirement

| CP2 brief (Projects.pdf §4.4.2) | Evidence |
|---|---|
| Basic vault storage working | One vault file per user and an index, `users.json`, in a data directory only the owner can open. Every change is saved at once: written to a temporary file and renamed over the old one, with the previous version kept as `.bak`, and refused if another session saved in between. Code: `storage.py`, `vaultfile.py`, `users.py`, `session.py`. Tests: `test_storage.py`, `test_vaultfile.py`, `test_session.py`, and `test_cli.py::test_entries_persist_after_quit`. Demo steps 3–13 |
| Simple credentials encrypted at rest using the chosen scheme | The scheme of [DESIGN.md §4](DESIGN.md#4-cryptographic-scheme-and-vault-format): the entries are encrypted with AES-256-GCM under a random data key (DEK), which is stored only wrapped, once under a key derived from the master password with Argon2id and once under a key derived from the recovery key with HKDF. No plaintext is written to disk, not even to a temporary file. Code: `crypto.py`, `vaultfile.py`. Tests: known-answer tests from RFC 9106 and RFC 5869 in `test_crypto.py`; `test_no_entry_text_appears_in_the_file` in `test_vaultfile.py` and `test_session.py`. Demo step 15 |
| Master password authentication; the vault unlocks only on successful verification | The key derived from the password must unwrap the DEK, which AES-GCM authenticates. A wrong password, an unknown username, a damaged vault and an edited header all fail with the same `Login failed.`, after one Argon2id run each and a delay that doubles from 1 s up to 32 s. Before login, the only commands are `register`, `login`, `recover`, `help` and `quit`. Code: `users.py` (`Accounts.login`, `Backoff`), `vaultfile.py` (`unlock_with_password`). Tests: `test_users.py::test_every_failed_login_looks_the_same_and_costs_one_kdf_run`, `test_a_tampered_vault_fails_like_a_wrong_password`, `test_failed_logins_wait_longer_each_time_up_to_the_cap`. Demo steps 4, 5 and 16 |
| A usable interface that never prints passwords in cleartext | A prompt with `help`, short error messages and masked input. The views of an entry that the session hands to the interface have no password field, `show` prints `********`, and `copy` and `gen` put a password on the clipboard, which is cleared after 20 s and kept out of the Windows clipboard history. Every printed line is stripped of control characters and terminal escape sequences. The only secret ever printed is the recovery key, once, so that the user can write it down. Code: `cli.py`, `entries.py` (`EntryView`), `clipboard.py`. Tests: `test_cli.py::test_no_password_is_ever_printed`, `test_copy_puts_the_password_on_the_clipboard_and_never_prints_it`, `test_gen_copies_a_new_password_and_never_prints_it`; `test_entries.py::test_views_have_no_password`. Demo steps 6–9 |
| Build and run instructions that work on a clean machine | [README.md, *Build and run*](README.md#build-and-run). The `readme-smoke` CI job runs the README's install commands verbatim on fresh Windows and Linux runners on every change. Also checked by hand on 12 Oct 2026: a fresh clone on Windows 11 with Python 3.14.7, following the README alone |
| A commit history showing incremental progress | Every unit of work is a GitHub issue closed by its own pull request: for this checkpoint, 18 issues (#12–#28 and #57) and their 18 pull requests (#30–#60). Pull requests are merged with rebase, so every small commit lands on `main` with its own date: `git log --reverse main` |

The project brief asks for a master password "stored securely with a hashing method such as
bcrypt" (Projects.pdf §4.2). Here nothing derived from it is stored at all: Argon2id, a
password-hashing function like bcrypt, derives the key that unwraps the DEK, and AES-GCM checks the
result. Argon2id won the
Password Hashing Competition and is memory-hard, at 64 MiB per guess here, whereas bcrypt uses
about 4 KiB and is therefore cheaper to attack with GPUs. A stored hash next to the vault would
also give a thief a second target. Details:
[DESIGN.md §6](DESIGN.md#brief-requirements-met-in-a-different-way).

### Tests and checks

CI on `main` at `ccd736b` (11 Oct 2026), on Windows and Ubuntu with Python 3.12 and 3.14:

- 389 test functions. With their parameters, 750 tests run on Windows, where 749 pass and 1 is
  skipped (the clipboard tool choice of Linux and macOS), and 745 run on Linux, where all pass.
- Branch coverage over the four runs combined: 99% (1640 statements, 334 branches). CI fails below
  80%.
- `ruff`, `mypy` in strict mode, `bandit`, `pip-audit` on the pinned dependencies, and a `gitleaks`
  scan of every commit.

[DESIGN.md §7](DESIGN.md#7-threat--code--test-map) maps every threat to the code and the tests that
handle it.

### Changes since Checkpoint 1

Each change with its reason is in [DESIGN.md §6](DESIGN.md#6-as-built).

- So that the interface never prints a password: `copy` moved here from Checkpoint 3,
  `show --reveal` was removed, and `gen` copies instead of printing (D1–D3).
- Windows is the primary platform. `pywin32` creates the owner-only access lists and puts copies on
  the clipboard so they stay out of its history; `pyperclip` was dropped (D4–D6).
- Found while building: a ceiling on the Argon2id settings (D8), keys in buffers that can be
  zeroed (D9), associated data for each copy of the DEK (D10), a 32 s cap on the login delay (D11),
  and auto-lock driven by each interface (D14).
- Three threats added: a password read from the screen (T25), two sessions overwriting each other's
  saves (T28), and changing the wrong one of two similar entries (T29) (D7, D15, D16).
- The full-screen Textual TUI planned for Checkpoint 3 is being replaced by a desktop GUI
  (PySide6) on the same core. Its first issues (#43–#47) are open in this checkpoint.

### Known gaps and residual risks

For Checkpoint 3:

- TOTP secrets and SSH keys (UC9, UC10; T21, T22).
- Structured logging of key events (Projects.pdf §4.2; T17).
- Secure memory: the KEK and the DEK are zeroed `bytearray`s, but the master password and the
  decrypted entries are Python strings, which cannot be wiped (T13). Core dumps are not switched off
  yet (T14).
- Published release checksums (T24).

Accepted, each in [DESIGN.md §3](DESIGN.md#3-threat-model):

- The login delay is kept by the running program, so a restart starts again at 1 s. Every attempt
  still costs one Argon2id run (T2).
- The recovery key alone opens the vault, by design, and stays in the terminal scrollback after it
  is shown (T5, T25).
- Rolling back every file at once cannot be detected; the save counter shown at login only helps the
  user notice (T9).
- Another process of the same user can read the clipboard during the 20 s (T18).
- `passwd` keeps the DEK, so an older copy of the vault file still opens with the old password
  ([DESIGN.md §4](DESIGN.md#4-cryptographic-scheme-and-vault-format), *Password change*).
- Two saves at the same moment can still race; the overwritten version stays in `.bak` (T28).

### Demo script

About ten minutes on Windows, with a throwaway data directory. Install as in the
[README](README.md#build-and-run), then in PowerShell, from the clone:

```powershell
$env:YUNARPASS_HOME = "$env:TEMP\yunarpass-demo"
.venv\Scripts\python -m yunarpass
```

At the prompt (passwords and the recovery key are typed at masked prompts):

| # | Type | Expect | Shows |
|---|---|---|---|
| 1 | `register`, username `alice`, password `short` | `Error: the master password must have at least 12 characters.` | Password policy (T1) |
| 2 | `register`, `alice`, `Unbelievable` | `Error: the master password is one of the 10 000 most common passwords.` | Blocklist, ignoring case (T1) |
| 3 | `register`, `alice`, a good password, twice | The recovery key, once. Note it, then press Enter | UC1 (T5) |
| 4 | `login`, `alice`, a wrong password; then `login`, `bob`, any password | `Login failed.` both times, the second after a wait | Unlocks only after verification (T2, T4) |
| 5 | `login`, `alice`, the right password | `Vault unlocked. Saved 0 times.` | UC2 |
| 6 | `add github`: `alice@example.com`, password `gen`, any URL and notes. Then `add bank` with a password typed twice | `Generated a 20-character password. It is not shown; copy puts it on the clipboard.` | UC3, UC5 |
| 7 | `list`, then `show bank` | IDs, names and usernames; `Password: ********` | No password printed (T25) |
| 8 | `copy bank`. Paste it into Notepad, open the clipboard history with Win+V, then wait 20 s and paste again | It pastes, it is not in the history, and after 20 s nothing pastes | UC4 (T18) |
| 9 | `gen 32` | `Copied a new 32-character password. The clipboard is cleared in 20 seconds.` | T20, T25 |
| 10 | `rm github`, then `yes` | The entry is shown before it is deleted | T29 |
| 11 | `passwd`: the current password, then a new one, twice | `Master password changed. Your recovery key stays the same.` | UC7 |
| 12 | `lock`, then `list` | `Vault locked.`, then `Unknown command. Type help to see the commands.` | UC6 (T13, T15) |
| 13 | `login` with the new password, then `lock` | `Vault unlocked. Saved 3 times.`: two adds and one delete | Every change saved at once (T9) |
| 14 | `recover`: `alice`, the key from step 3, a new password, twice. Then `quit` | A new recovery key, once, and `Vault unlocked.` | UC8 (T5) |

Optional, for auto-lock: log in, leave the prompt alone for 5 minutes, then type `list`. It is not
run: `Vault locked after 5 minutes without input. Log in again to continue.`

Then in PowerShell:

```powershell
# 15. The vault file shows the account name, the vault ID, the Argon2id settings and Base64,
#     but no entry's name, username, URL or password: the search finds nothing
Get-Content $env:YUNARPASS_HOME\vault-*.json
Select-String -Path $env:YUNARPASS_HOME\vault-*.json -Pattern bank, github, example -SimpleMatch

# 16. Weaken the Argon2id settings in the header (3 iterations to 1), then log in: Login failed.
$v = Get-ChildItem $env:YUNARPASS_HOME\vault-*.json
(Get-Content $v -Raw) -replace '"t": 3', '"t": 1' | Set-Content $v -NoNewline -Encoding ascii
.venv\Scripts\python -m yunarpass
#     Put the 3 back, and the same login works again
(Get-Content $v -Raw) -replace '"t": 1', '"t": 3' | Set-Content $v -NoNewline -Encoding ascii
.venv\Scripts\python -m yunarpass

# 17. Owner-only: one access entry, for the current user, inherited from nothing
(Get-Acl $env:YUNARPASS_HOME).Access | Format-Table IdentityReference, FileSystemRights, IsInherited

Remove-Item -Recurse -Force $env:YUNARPASS_HOME
```

## Checkpoint 3: near-final state

Due 27 Nov 2026 (Moodle). **Done** on `main` on 27 Nov 2026. Tracked in the
[CP3 milestone](https://github.com/OnarYusifov/secure-programming/milestone/2), issues #64–#69.

### The brief, requirement by requirement

| CP3 brief (Projects.pdf §4.4.3) | Evidence |
|---|---|
| Secure memory handling completed | Every key (the KEK, the recovery KEK, the DEK and a new recovery key) lives in a `SecretBuffer`: locked in RAM with `VirtualLock` or `mlock`, so it never reaches the pagefile or swap; pinned, so it cannot move; zeroed with `memset` by `wipe()`, and by the garbage collector if a caller forgot. A new DEK goes from the OS CSPRNG straight into its buffer. At startup crash dumps and Python's fault handler are off; on Linux the process is not dumpable. Lengths are checked before they reach `ctypes`. Code: `memory.py`, `crypto.py`, `cli.main`. Tests: `test_memory.py` (29 functions), for example `test_every_kek_is_wiped_after_a_password_change`, `test_a_buffer_is_locked_in_ram`, `test_harden_process_switches_off_crash_dumps`. DESIGN.md T13, T14, D17, D23 |
| Full input validation and sanitization on all fields | Allow-lists and limits for every input (README, DESIGN.md §4), the output sanitizer on every printed line, strict parsers for every file. New: the master password refuses unsafe characters (D18), a surrogate pair typed at a masked prompt is joined (D19), the minimum length is 15 (D22). Tests: `test_validation.py` (39 functions, 467 cases) walks every input at and beyond its limits, with control characters, escape sequences, bidirectional controls, lone surrogates and format-string lookalikes; `test_fuzz.py` sends 2000 seeded mutations to each parser |
| Structured logging of key events and secure error handling | `audit.log`: one JSON line per event (register, login, lock, passwd, recover, entry changes, copies, refusals, errors) with allow-listed fields only. A failed login names the user only if the account exists; errors are logged by class name, also from other threads; the user sees one generic message. Code: `audit.py`, `storage.DataDir.append_log`. Tests: `test_audit.py` (17), and `test_cli.py::test_every_command_is_logged_and_no_secret_reaches_the_log`, which runs every command and then searches the log for each secret it typed. DESIGN.md T17, D20 |
| Per-user access control enforced on every record operation | Before every operation on the entries and before `passwd`, the session checks, deny by default, that `users.json` still maps the account to the vault and that the vault names the account. A refusal closes the session, zeroes the DEK and is logged; entry IDs of another vault fail like IDs that do not exist. Code: `session.Session._authorize`, `users.Accounts._owns`. Tests: `test_access.py`, with two users in one data directory and every operation tried after the account was removed or remapped. DESIGN.md T30, D21 |
| Test cases written and passing, including input-validation edge cases and memory-handling checks | 494 test functions, 1351 tests: 1347 pass on Windows and 4 are skipped there (Linux and macOS only). See *Tests and checks* below |
| Draft report covering the Introduction, Implementation, Security Analysis and Conclusion | [REPORT.md](REPORT.md) |

### Tests and checks

Run on 27 Nov 2026 on Windows 11 with Python 3.14, with `scripts/check.ps1`:

- `pytest`: 1347 passed, 4 skipped. Branch coverage of this one run: 95% (1975 statements, 426
  branches); code that runs only on Linux counts as not covered here.
- `ruff` (lint and format), `mypy --strict`, `bandit`: no findings.
- `pip-audit`: one advisory, GHSA-xmj3-9gf7-h52w in `setuptools` 84.0.0. Both lock files now pin
  84.2.1, and the audit is clean.
- Mutation fuzzing: 14 000 seeded cases over seven parsers; each raised only its own documented
  error.

The GitHub Actions pipeline was paused for this checkpoint, so the checks ran on the development
machine, and the test matrix did not run on Linux. The Linux code of `memory.py` (`mlock`, the core
limit, `prctl`) was checked by hand in WSL Ubuntu 24.04.

### Changes since Checkpoint 2

Each change with its reason is in [DESIGN.md §6](DESIGN.md#6-as-built), D17–D24.

- New: the audit log (D20), the ownership check on every record operation (D21, new threat T30),
  locked key buffers and process hardening (D17).
- Found by the new tests: unsafe characters in the master password (D18) and emoji at a masked
  prompt on Windows (D19).
- From a review against the course lectures (D23): the master-password minimum is 15 (D22,
  NIST SP 800-63B-4); lengths are bounded before `ctypes`; the fault handler is off; the log's write
  loop cannot spin; fuzz tests; a local check script; the `setuptools` update.
- Scope: TOTP secrets, SSH keys and the desktop GUI are not part of this version (D24). The GUI
  issues (#43–#53) are closed as not planned.
- Release checksums and a build-provenance attestation were published with v0.1.0 (#62), which
  closes the T24 gap.

### Known gaps and residual risks

For the final submission (4 Dec 2026):

- The report as a PDF in the TalTech thesis format, a user manual, and a document with the test
  cases and their results (Projects.pdf §4.3).
- A test run on Linux, in CI or by hand.

Accepted, each in [DESIGN.md §3](DESIGN.md#3-threat-model): the list of Checkpoint 2 stays, plus:

- Python strings (the master password as typed, the decrypted entries) cannot be overwritten (T13).
- Memory locking is best effort; if the OS refuses, a key buffer works unlocked (T14).
- A change to `users.json` between the ownership check and the operation lets one operation through,
  on data the user could already read (T30).

### Demo additions

After the Checkpoint 2 demo, with the same throwaway data directory:

| # | Type | Expect | Shows |
|---|---|---|---|
| 1 | `register`, `bob`, a 14-character password | `Error: the master password must have at least 15 characters.` | Policy (T1, D22) |
| 2 | In PowerShell: `Get-Content $env:YUNARPASS_HOME\audit.log`, then `Select-String -Path $env:YUNARPASS_HOME\audit.log -Pattern bank, github, example -SimpleMatch` | One JSON line per event, with usernames and entry IDs; the search finds nothing | Audit log without secrets (T17) |
| 3 | Log in as `alice` in one window. In a second window: `$u = "$env:YUNARPASS_HOME\users.json"; (Get-Content $u -Raw) -replace '"alice"', '"alice2"' \| Set-Content $u -NoNewline -Encoding ascii`. Back in the first window: `list` | `Error: this account does not own the vault any more, so it was locked; log in again.` and `Vault locked.`; the log shows `access.denied`. Put `"alice"` back the same way | Ownership check on every operation (T30) |
| 4 | `.venv\Scripts\python -c "from yunarpass import memory; print(memory.SecretBuffer(32))"`, then `.venv\Scripts\python -m pytest tests/test_memory.py tests/test_fuzz.py -q` | `<SecretBuffer: 32 bytes>`, never the content; the tests pass | Secure memory, fuzzing |
