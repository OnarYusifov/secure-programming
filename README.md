# yunarpass

A local, multi-user password manager for the terminal. Semester project for ICS0022 Secure
Programming (TalTech, autumn 2026).

Each user has their own vault, encrypted with a key derived from their master password. A paper
recovery key, shown once at registration, is the only way back in if the master password is
forgotten. Key events go to a private audit log that never holds a secret.

Design document: [DESIGN.md](DESIGN.md) (assets, architecture, threat model, crypto scheme,
deviations as built, threat-to-code map). Progress notes per checkpoint: [PROGRESS.md](PROGRESS.md).

## Scope

In scope:

- Multi-user accounts on one machine, one encrypted vault file per user
- Login entries: name, username, password, URL and notes
- Password generation with a CSPRNG
- Copy to clipboard with automatic clearing
- Auto-lock after inactivity
- Master-password change and recovery with a paper recovery key
- Per-user access control on every operation on the entries
- A structured audit log of key events, without secrets
- Keys kept in memory that is locked in RAM and overwritten after use

Out of scope: browser integration, cloud sync, sharing entries between users, and protection
against a compromised operating system or administrator-level malware (see the assumptions in
[DESIGN.md](DESIGN.md#assumptions-and-out-of-scope)). TOTP secrets, SSH keys and a graphical
interface were planned earlier and are not part of this version
([DESIGN.md §6](DESIGN.md#6-as-built), D24).

## Commands

The tool is an interactive prompt (REPL). Secrets are always entered at a masked prompt, never as
command-line arguments, so they cannot end up in the shell history or the process list.

Passwords are never printed. `show` masks them, `gen` puts a new password in the clipboard or
straight into an entry, and `copy` is the way to use a stored password. The only secret the tool
ever prints is the recovery key, once, because the user has to write it down.

The prompt accepts only the commands listed by `help`, and a line of at most 256 characters. An
empty line does nothing (it never repeats the last command), and an unknown command is not printed
back, in case it was a password typed at the wrong prompt. Text that comes from a user or a file is
printed without control characters, terminal escape sequences or bidirectional controls, so it
cannot clear the screen, move the cursor or disguise itself. Errors are short messages, never a
traceback. Ctrl-C cancels the command in progress; at the prompt, Ctrl-C or the end of input (Ctrl-D,
or Ctrl-Z then Enter on Windows) exits. The program itself takes no command-line arguments other
than `--version` and `--help`, and refuses any other without printing it back.

Before unlocking:

| Command | Action |
|---|---|
| `register` | Create an account and a vault; prints the recovery key once |
| `login` | Unlock a vault with the master password |
| `recover` | Unlock with the recovery key, then set a new master password and get a new recovery key |
| `quit` | Exit |

`register` asks for a username, then for the master password twice. A username has 3 to 32
characters: lowercase letters a-z, digits, `_` and `-`, starting with a letter or a digit. The
master password needs 15 to 1024 characters and must not be one of the 10 000 most common
passwords (the [SecLists](https://github.com/danielmiessler/SecLists) list, shipped with the
program, checked offline and ignoring case). Creating the vault takes a moment, because the key is
derived with Argon2id. The recovery key is then printed once, as eight groups of four characters.
Write it down: it is not stored anywhere, and it is the only way back in if the master password is
forgotten.

`login` asks for the username and the master password. Every failure, whether an unknown
username, a wrong password or a damaged or swapped vault file, gives the same `Login failed.`, and
each one makes the next attempt wait longer: 1 s, then 2, 4 and so on up to 32 s. After unlocking,
yunarpass prints how many times the vault has been saved. If that number is lower than you
remember, an older copy of the vault file was put back in place. `quit`, Ctrl-C at the prompt and
the end of input lock the vault, which wipes its key from memory.

`recover` is the way back in after a forgotten master password. It asks for the username, the
recovery key, and a new master password twice; the key is typed at a masked prompt, in upper or
lower case, with or without the dashes. The new password follows the same rules as at
registration. If the key is right, the vault gets the new master password and a new recovery key,
which is printed once, as at registration, and the vault is unlocked. From then on the old key and
the old password no longer open the vault: a key that has been used may have been seen. A wrong or
mistyped key and an unknown username all give the same `Recovery failed.`, with the same growing
wait as a failed login.

After unlocking (`yunarpass:<username>>` prompt):

| Command | Action |
|---|---|
| `add <name>` | Add a login entry: prompts for username, password (masked; type `gen` to generate one), URL and notes |
| `list` | List the entries: ID, name, type and username, never a password |
| `show <name or ID>` | Show an entry; the password is always masked |
| `copy <name or ID>` | Copy the password to the clipboard; cleared after 20 s, and kept out of the clipboard history on Windows |
| `edit <name or ID>` | Edit an entry: Enter keeps a value, `-` clears it; the password prompt is masked and also accepts `gen` |
| `rm <name or ID>` | Delete an entry, after showing it and asking you to type `yes` |
| `gen [length]` | Generate a password (20 characters by default, 12 to 128) with letters, digits and symbols, and copy it to the clipboard; it is never printed |
| `passwd` | Change the master password |
| `lock` | Lock the vault and clear the clipboard; also happens automatically after 5 minutes idle |
| `quit` | Lock and exit |

Entry names have 1 to 64 characters: letters, digits, `.`, `_`, `@` and `-`, starting with a letter
or a digit. Two entries may have the same name, such as a personal and a work `github`, and names
are compared without regard to case. A username can have up to 256 characters, a password 1024, a URL 2048 and the notes 4096;
control characters and terminal escape sequences are refused in all of them. `add` checks each
answer as soon as it is typed and asks for the password twice. `show` prints every field except the
password, which always appears as `********`, whatever its length.

Every entry also has an ID, which `list` and `show` print, like `3f9c0d`: the first 6 characters of
a random 128-bit number, or a few more if another entry's ID starts the same way. `show`, `copy`,
`edit` and `rm` take a name or an ID. If several entries have the name you typed, `edit` and `rm`
change nothing; they list those entries with their IDs, and you repeat the command with the ID you
mean. `show` and `copy` ask which one you mean instead (Enter cancels). `rm` always shows the entry
first and deletes it only after you type `yes`.

```
yunarpass:alice> list
2 entries:
  3f9c0d  github  login  alice@personal.com
  a71e42  github  login  alice@work.com
yunarpass:alice> rm github
2 entries are named github:
  3f9c0d  github  login  alice@personal.com
  a71e42  github  login  alice@work.com
To change or delete one of them, use its ID, for example: rm 3f9c0d
```

`copy` and `gen` put a password on the clipboard and say so; the password itself is never shown.
After 20 seconds yunarpass clears the clipboard, but only if it still holds that password, so
anything you copied in the meantime stays. Locking the vault and leaving the prompt (`quit`,
Ctrl-C, the end of input) clear it too. On Windows the copy is marked so that it stays out of the clipboard history (Win+V)
and the cloud clipboard. Typing `gen` at the password prompt of `add` or `edit` fills in a new
20-character password without showing it; `copy` then gets it. `gen` takes a length from 12 to 128.

Every change is saved at once: the vault's counter goes up by one, and the vault file is encrypted
again under a fresh nonce and replaced atomically. If another yunarpass prompt logged in to the
same account has saved in the meantime, the change is refused instead of overwriting the other
one; log in again to see the newer version.

`passwd` asks for the current master password, then for the new one twice. The new one follows
the same rules as at registration, and a wrong current password waits like a failed login. Only
the copy of the vault's data key that the password protects is encrypted again, under a key
derived from the new password and a new salt: the entries are not touched, and the recovery key
keeps working.

`lock` locks the vault and goes back to the login prompt: the vault's key is wiped from memory,
the entries are dropped, and a password yunarpass put on the clipboard is cleared if it is still
there. The same happens by itself after 5 minutes without input, even in the middle of a command.
Nothing is printed at that moment, because the prompt is waiting for you; the next line you type
is not run, and yunarpass tells you that the vault was locked instead. The idle time keeps
counting while the computer sleeps, so a laptop that went to sleep with the vault unlocked finds
it locked when it wakes up. The 5 minutes are a fixed limit in the program.

## Audit log, access control and memory

**Audit log.** yunarpass writes key events to `audit.log` in the data directory, one JSON object
per line: registrations, logins (failed ones too), locks, password changes, recoveries, every
change to an entry, every copied password, refused operations and unexpected errors. For example:

```
{"time": "2026-11-27T15:02:09Z", "event": "login", "outcome": "success", "user": "alice"}
{"time": "2026-11-27T15:03:40Z", "event": "entry.add", "outcome": "success", "user": "alice", "entry": "3f9c0d2e8a7b4c61a2e5f0b9d8c7a6e1", "counter": 4}
```

A line holds the time (UTC), the event, the outcome and only a few checked fields: the username,
an entry's random ID, the save counter, a reason, or the class name of an error. It never holds a
password, a recovery key, a key, or an entry's name, username, URL or notes. A failed login names
the user only if that account exists, so a password typed into the username field by mistake never
reaches the log. The log is owner-only like every other data file. At 1 MiB it is renamed to
`audit.log.1`, which replaces the older one. If the log cannot be written, the command still
completes.

**Access control.** Each account reaches only its own vault: the vault is encrypted with that
account's keys and bound to its username. Before every operation on the entries, and before
`passwd`, yunarpass also checks that `users.json` still maps your account to the vault you
unlocked. If the account was removed, or its name now points at another vault, the operation is
refused, the vault locks itself and the refusal is logged. An entry ID from another user's vault is
treated like an ID that does not exist.

**Memory.** The keys (the key from the master password, the key from the recovery key and the
vault's data key) live in buffers that are locked in RAM, so they are not written to the pagefile
or swap, and are overwritten with zeros as soon as they are no longer needed. At startup yunarpass
switches off crash dumps and Python's fault tracebacks. Python strings, such as the master password
as typed and the decrypted entries, cannot be overwritten; they are dropped as soon as possible
([DESIGN.md](DESIGN.md#vault-in-memory-a1-a2-a3), T13).

`copy` was planned for Checkpoint 3 but moved into Checkpoint 2: the CP2 brief requires an
interface that never prints passwords, and without printing, the clipboard is the only way to get a
password out (see [DESIGN.md §6](DESIGN.md#6-as-built)).

## Download for Windows

On Windows 10 and 11 you can run yunarpass without installing Python: `yunarpass.exe` is one file
with Python and every dependency inside. Download it from the
[latest release](https://github.com/OnarYusifov/secure-programming/releases/latest) and double-click
it; the yunarpass prompt opens in a console window. Your data is stored in the same place as with
the Python install (see [Build and run](#build-and-run)).

The latest release, `v0.1.0`, is the Checkpoint 2 build. It does not have the audit log, the
ownership check or the 15-character minimum for the master password. For the current version,
install from source as [Build and run](#build-and-run) shows.

The .exe is not code-signed, so the browser may say it is not commonly downloaded (choose to keep
it), and Windows SmartScreen may say "Windows protected your PC" with an unknown publisher (choose
**More info**, then **Run anyway**). If the window closes as soon as it opens, start the program
from PowerShell (`.\yunarpass.exe`) to read the message it printed.

To check the download, compare its SHA-256 with `yunarpass.exe.sha256` from the same release:

```powershell
Get-FileHash .\yunarpass.exe -Algorithm SHA256
```

That only catches a damaged download, because whoever could replace the .exe could replace the
checksum too. To check that the file was built by this repository's CI from a tagged commit, use
the [GitHub CLI](https://cli.github.com/):

```powershell
gh attestation verify .\yunarpass.exe --repo OnarYusifov/secure-programming
```

## Build and run

Requirements: Python 3.12 or newer. Windows 10/11 is the primary platform, used for development
and the demo; Linux is also supported and tested in CI.

- For `copy` and `gen` on Linux: `wl-copy` and `wl-paste` (the `wl-clipboard` package, Wayland) or
  `xclip` (X11), installed in `/usr/bin`, `/bin` or `/usr/local/bin`; yunarpass does not search
  `PATH` for them. Windows and macOS need nothing extra.

Every dependency is installed from `requirements.txt` with `--require-hashes`, so pip refuses any
file whose SHA-256 differs from the pinned one. The program itself is then installed with
`--no-deps --no-build-isolation`, so that step downloads nothing: it builds with the hash-checked
`setuptools` installed just before.

Windows (PowerShell or Command Prompt):

<!-- readme-smoke: windows -->
```powershell
git clone https://github.com/OnarYusifov/secure-programming.git
cd secure-programming
python -m venv .venv
.venv\Scripts\python -m pip install --require-hashes -r requirements.txt
.venv\Scripts\python -m pip install --no-deps --no-build-isolation .
.venv\Scripts\python -m yunarpass
```

Linux and macOS:

<!-- readme-smoke: posix -->
```sh
git clone https://github.com/OnarYusifov/secure-programming.git
cd secure-programming
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.txt
.venv/bin/python -m pip install --no-deps --no-build-isolation .
.venv/bin/python -m yunarpass
```

The last line starts the prompt; type `help` there to see the commands. The commands call the
virtual environment's Python directly, so no activation script is needed.
CI runs these blocks verbatim on fresh Windows and Linux machines on every change (`readme-smoke`).

Data is stored in `~/.yunarpass/` (override with the `YUNARPASS_HOME` environment variable).
The directory and every file in it are created readable by the owner only: mode 0700/0600 on
Linux and macOS, and on Windows an access list that names only the current user and inherits
nothing from the parent folder. yunarpass refuses to use the directory, rather than repair it, if
it is a symlink or junction, belongs to another user, or has been opened up to anyone else. It
also refuses a data file that is a link, has a second hard link or is larger than 8 MiB.

Each vault is a JSON file, `vault-<random id>.json`. Its username, vault ID and key-derivation
settings can be read, but they are authenticated, so an edited value makes the vault refuse to
open; the entries and both copies of the data key are encrypted. The format is in
[DESIGN.md §4](DESIGN.md#4-cryptographic-scheme-and-vault-format). `users.json` lists the
usernames with their vault IDs, and nothing else.

Every save writes a temporary file and renames it over the old one, so a crash or power cut leaves
either the old or the new version, never a half-written file. The version before the last save is
kept next to each file as `users.json.bak` or `vault-<id>.json.bak`.

Development, with the virtual environment activated (`.venv\Scripts\activate` on Windows,
`source .venv/bin/activate` elsewhere; if PowerShell refuses to run the script, allow it once with
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`):

```sh
pip install --require-hashes -r requirements.txt
pip install -r requirements-dev.txt
pip install -e .
ruff check .
mypy
bandit -r src
pytest --cov
```

`pytest --cov` measures branch coverage and fails below 80%; plain `pytest` skips the measurement.

Before a commit or a push, `scripts/check.ps1` runs every check of the CI pipeline on your machine
and stops at the first one that fails: ruff (lint and format), mypy, bandit, pip-audit, pytest with
the 80% coverage floor, and gitleaks if it is installed. Run it from the repository root, after the
install steps above (`.\scripts\check.ps1` in Windows PowerShell, `pwsh scripts/check.ps1`
elsewhere).
Locally it counts the other OS's code (Windows ACLs, POSIX modes) as not covered; CI applies the
80% floor to the Windows and Linux runs combined.

To change a runtime dependency, edit `requirements.in` and regenerate the lock file on Windows, so
the Windows-only `pywin32` pin keeps its marker:

```sh
python -m piptools compile --generate-hashes --allow-unsafe --strip-extras --no-emit-index-url requirements.in
```

To build `yunarpass.exe` on Windows, in the activated virtual environment:

```powershell
pip install --require-hashes -r requirements.txt -r requirements-build.txt
pip install --no-deps --no-build-isolation .
pyinstaller --onefile --console --name yunarpass --collect-data yunarpass --hidden-import win32timezone --noconfirm --clean src/yunarpass/__main__.py
```

The .exe is written to `dist\`. The build tools are pinned in `requirements-build.txt`, which is
regenerated from `requirements-build.in` with the same `piptools compile` command.

To make a release, set the new version in `pyproject.toml` and `src/yunarpass/__init__.py` in a
pull request. Once it is merged, tag that commit on `main` and push the tag:

```sh
git tag v0.1.0
git push origin v0.1.0
```

CI then runs every check on the tagged commit and stops if the version the .exe reports differs
from the tag. If everything passes, it publishes a GitHub Release with `yunarpass.exe`, its
SHA-256 and a build-provenance attestation.

The same checks run in CI on every pull request and every push to `main`: lint and security scans
once, a [gitleaks](https://github.com/gitleaks/gitleaks) secret scan over the whole git history,
type checks and tests on Ubuntu and Windows with Python 3.12 and 3.14, a coverage job that
combines the four test runs and checks the 80% floor, and an `exe` job that builds `yunarpass.exe`
on Windows, starts it once and keeps it on the run's page for seven days. The `ci-ok` job passes
only when all of them pass.

The GitHub Actions workflow is paused since 27 November 2026, so `main` does not require `ci-ok`
now, and a pushed tag does not make a release. Before each push, run the same checks on your
computer with `.\scripts\check.ps1`: ruff, mypy, bandit, pip-audit, and the tests with the 80%
coverage floor. With gitleaks installed, the script also runs the secret scan. To start the
pipeline again, run `gh workflow enable CI`.

## Status

| Checkpoint | Due | State |
|---|---|---|
| 1. Threat model and architecture | 25 Sep 2026 | Done: [DESIGN.md](DESIGN.md) |
| 2. Core implemented | 30 Oct 2026 | Done: [PROGRESS.md](PROGRESS.md) |
| 3. Near-final | 27 Nov 2026 | Done: [PROGRESS.md](PROGRESS.md) |
| Final report and code | 4 Dec 2026 | Done: [REPORT.md](REPORT.md) |
