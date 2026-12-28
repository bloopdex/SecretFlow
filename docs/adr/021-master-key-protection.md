# ADR-021: Master key protection: systemd credentials; no built-in KMS client

- Status: accepted (2026-12-28, for 1.6.0)

**Context.** The master key is a 32-byte file (`secretflow-master-key-v1:` header). Whoever reads it and the database
reads every secret. Today it sits in `/etc/guardchange/master.key`, mode 0600, owned by the service user. That
protects it from other users, but not from:
- a copy of `/etc` or the root file system (backups, images, a lost disk);
- anyone root on a host where the key was never meant to leave.

Two common answers:
- a TPM-sealed or host-encrypted credential, decrypted only for the service at start;
- an external KMS that wraps the key, so the host stores only ciphertext.

**Decision.**
- **systemd credentials, without code changes.** `deploy/systemd/master-key-credential.conf` is a drop-in for both
  units:
  - `LoadCredentialEncrypted=master.key:/etc/credstore.encrypted/guardchange.master.key`;
  - `GUARDCHANGE_MASTER_KEY_FILE=%d/master.key`.

  The operator encrypts the existing key file once with `systemd-creds encrypt --name=master.key`, using `tpm2`,
  `host+tpm2` or `host`, and deletes the plain file. systemd decrypts it at each start into the unit's credentials
  directory. That directory is:
  - private to the unit;
  - read-only;
  - kept in memory, never swapped;
  - removed when the unit stops.

  The server already reads any key file path, so nothing in GuardChange changes. The file format, the key derivation
  and every stored byte stay the same.
- **Tested** in the CI job `systemd` on a real systemd (host key, because runners have no TPM):
  - start, readiness and a secret read with the plain key file removed;
  - a backup and its verification under the credential;
  - the exposure score is still at most 2.0;
  - a master-key rotation through the documented procedure, then the old credential refused with
    `wrong_master_key`.
- **Rotation procedure** (docs/deployment.md):
  - with the server stopped, decrypt the credential into a fresh root-made directory on `/run` (memory);
  - run `server rotate-master-key` there as the service user;
  - encrypt the new key as the credential, keeping the old credential for backups taken before the rotation;
  - delete the directory.

  The plain key exists only in memory, only for the rotation.
- **No built-in KMS client, for now.** Wrapping the key with AWS KMS, GCP KMS, Azure Key Vault or a Vault/OpenBao
  transit engine would need:
  - one SDK or HTTP client per provider, with its own authentication (instance roles, workload identity);
  - a network dependency at every start, which is a new way to be unavailable;
  - credentials or an account to test it for real.

  The plan allowed a KMS client only if it could be tested for real, and that would require cloud credentials that
  are not available. A client tested only against emulators would ship untested failure modes, so none is built.
  An operator who needs a KMS can still use one without GuardChange code. `LoadCredential=` also accepts an
  `AF_UNIX` socket path: a local agent can unwrap the key with the KMS and hand it to systemd at start
  (systemd.exec(5)). In a container, the orchestrator's secret store mounts the key file, as before (ADR-019).

**Alternatives.**
- *Read `$CREDENTIALS_DIRECTORY/master.key` automatically.* It would save one line of configuration, but add a second,
  implicit key location that `check-config` and operators would have to reason about. The explicit `%d` path keeps
  one rule: the key is where `GUARDCHANGE_MASTER_KEY_FILE` points.
- *A passphrase-wrapped key file (an Argon2 KDF and a prompt).* This fails for an unattended service. Something
  would have to store the passphrase, which moves the same problem.
- *PKCS#11 or an HSM.* A native dependency and a vendor matrix that cannot be tested in CI. Revisit on demand.

**Consequences.**
- On a host with a TPM2, a copy of `/etc` or of the disk without the machine does not reveal the key, provided it
  was encrypted with `tpm2` or `host+tpm2`. Root on the running host can still decrypt it: systemd credentials
  protect data at rest, not a compromised host. The threat model says so (T27).
- Admin commands that open the database offline (`rotate-master-key`, `verify-backup` by hand, `anchor`) need the
  key. They either use the decrypt procedure above, or run under `systemd-run -p LoadCredentialEncrypted=...`.
- Requires systemd 250 or later, the release that added `systemd-creds` and `LoadCredentialEncrypted=`. Debian 12
  and RHEL 9 (252) and Ubuntu 24.04 (255, tested in CI) qualify. Ubuntu 22.04 (249) does not, so it keeps the
  plain key file.
