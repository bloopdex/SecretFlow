# ADR-013: Owner-only ACLs on Windows, set with icacls

- Status: accepted (2026-12-27, for 1.1.0); amended the same day after an independent review

**Context.** On Unix, GuardChange creates its sensitive files owner-only: the database (mode 0600, and SQLite gives
`-wal`/`-shm` the same mode), backups, the master key, the CLI profile and `render`/`get --out` files. The data
directory is 0700. On Windows, 1.0.0 did nothing: files kept the ACL inherited from their directory. In a user
profile that inherited ACL is already close to owner-only (SYSTEM, Administrators, the user). Under
`C:\ProgramData`, a shared drive or a service directory it usually lets every local user read. ADR-012 closes what a
writer of the database can do; this closes who can read or write the files in the first place.

**Decision.** On Windows, `store::restrict` replaces the ACL of a file or directory. It removes inheritance and
grants full control to the SID of the user running the process, and nobody else. It then makes that SID the owner:
a file first created by someone else (say a planted, empty `guardchange.db`) would otherwise stay theirs, and an
owner can always rewrite the ACL. Explicit entries for anyone else (a creator's default ACL, an earlier grant)
are then removed by name and the result is read back: anything but exactly one full-control entry is an error.
The first implementation missed such explicit entries; Windows CI caught it (runner directories carry explicit
SYSTEM and Administrators entries), and `explicit_entries_for_others_are_removed` now covers it. On a directory the entry is
inheritable (`(OI)(CI)`), so files created in the data directory are owner-only from the moment they exist. This is
the closest equivalent of 0600/0700. It is applied where Unix sets modes, and before any content is written.

New sensitive files are made by `store::create_private`. It creates the file exclusively (`create_new`), with
mode 0600 on Unix and, on Windows, with no sharing (`share_mode(0)`), so no other process can open it while the
ACL is set. The ACL is set while that handle is held. If it fails, the file is removed. Content is written only
afterwards. That leaves no window in which another account can open a new key, backup or profile.

- the data directory at `server init`, and at every local open (installs from 1.0 never restricted it);
- the database at every open. The `-wal` and `-shm` files are created empty first if SQLite has not created them
  yet, so they never hold data under the old ACL;
- the master key file, before the key is written;
- backups (created empty, restricted, then filled by `VACUUM INTO`);
- every CLI file written through `write_private`: profile, `get --out`, `render`, `agent --render`.

If the ACL cannot be set, the operation fails, as a failed `chmod` does on Unix: GuardChange does not run with
weaker protection than it claims. Data must be on NTFS (or ReFS).

**Implementation.** `icacls.exe` and `whoami.exe` from `%SystemRoot%\System32`, called with an absolute path and
the SID (never a localized account name). The workspace forbids `unsafe` code (`unsafe_code = "forbid"`), and the
Win32 security API needs FFI. A maintained, safe ACL crate would replace the subprocess; the code marks this as a
`shortcut:`. The SID is looked up once per process.

**Consequences.**

- Run `server init` as the account that runs the server: like Unix 0600 files created by root, files initialized by
  one Windows user cannot be opened by another. operations.md says so.
- Administrators lose read access, but can take ownership, as root can read anything on Unix. This defends against
  other ordinary accounts, not against administrators.
- Existing 1.0 installations are restricted at their next open. That covers the database and its side files. The
  master key file of an existing installation is not rewritten: operations.md tells Windows operators to restrict
  it, or rotate the master key, which writes the new key owner-only.
- A few subprocess launches at open and on file writes, about tens of milliseconds on Windows. These are not
  per-request costs.
- Verified on Windows CI by reading the ACL back (`icacls`): exactly one entry with full control, on the data
  directory, key, database, `-wal`/`-shm`, backups and rendered files. A mutation check (`restrict` made a no-op)
  makes the test fail.
- Not equivalent to Unix in one respect: a Windows administrator can take ownership of anything, and backup
  privileges bypass ACLs. On Unix root has the same power. Neither OS defends against its administrator.

**Alternatives considered.** Win32 FFI (`SetNamedSecurityInfoW`) would need `unsafe`, which the workspace forbids.
Old ACL crates (`windows-acl`) are unmaintained. A documentation-only stance ("put the data in a protected
directory") was 1.0's position: it leaves the default unsafe on shared machines.
