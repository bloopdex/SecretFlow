# Recovery guide

What to do when something has gone wrong, in the order to try it. Each procedure names the test that exercises it.
Commands and their details are in [operations.md](operations.md); `$D` is the data directory, `$K` the master key
file and `$A` the anchor file (if you use one). Stop the server before any command marked *(offline)*.

**Before you need this:**
- keep an offline copy of the master key, apart from database backups;
- take backups on a schedule and run `guardchange server verify-backup --backup <file> --data-dir $D
  --master-key-file $K` on each one;
- keep an audit anchor (ADR-015).

A backup that was never verified is a hope, not a backup.

## The master key is lost

Values cannot be recovered without it, by design (ADR-003): there is no back door.

1. Find the offline copy and check it: `guardchange server check --data-dir $D --master-key-file <copy>`. A wrong
   key is refused (`wrong_master_key`) without changing anything.
2. If no copy exists, the stored values are gone. Initialize a new installation and set every secret again from its
   source system (a database password reset, a new API key). Rotate every credential that was stored: you cannot
   prove which ones leaked with the key.

Evidence: `audit_chain_detects_tampering_and_wrong_keys`, `master_key_rotation_rewraps_rechains_and_retires_the_old_key`
(the old key no longer opens anything).

## A master-key rotation or a backup was interrupted

- *Rotation* (killed, power loss): run `guardchange server check --data-dir $D --master-key-file <file>` with the
  old key, then with the new one. Exactly one opens the database. If it is the old one, the rotation did not happen:
  delete the new key file and rotate again. If it is the new one, it did: continue with step 2 of the rotation.
- *Rotation with `guardchange-rotate-credential`* that stopped with "rotation did not finish": find the working key
  as above, using the two files in the `/run/guardchange-rekey.*` directory it names. If it is `new.key`, finish by
  hand, then delete that directory:
  ```bash
  sudo systemd-creds encrypt --with-key=tpm2 --name=master.key "$rk/new.key" /etc/credstore.encrypted/guardchange.master.key.new
  sudo cp "$rk/new.key" /media/usb-key/guardchange-master-$(date -u +%Y%m%dT%H%M%SZ).key   # the escrow copy
  sudo mv /etc/credstore.encrypted/guardchange.master.key /etc/credstore.encrypted/guardchange.master.key.$(date -u +%Y%m%dT%H%M%SZ).old
  sudo mv /etc/credstore.encrypted/guardchange.master.key.new /etc/credstore.encrypted/guardchange.master.key
  sudo systemctl start guardchange guardchange-backup.timer
  ```
  If it reported that the server does not stay up after the rotation, read `journalctl -u guardchange`. An anchor
  refusal means the rotation ran without the anchor: accept the re-keyed log with `server anchor --reset --reason
  "master key rotation"`, run with the new key (the `systemd-run` form in docs/deployment.md).
- *The credential no longer decrypts* after a firmware or Secure Boot change (a TPM credential sealed to PCR 7, the
  default of many systemd versions): the server and backups fail at start. Re-create the credential from the escrowed
  key (`systemd-creds encrypt --name=master.key <escrowed key> /etc/credstore.encrypted/guardchange.master.key`), then
  start the server.
- *Backup*: a backup is renamed to its final name only when complete. A leftover `<name>.partial` is an incomplete
  copy; delete it and take the backup again. The live database is not affected.

Evidence: `faults::a_master_key_rotation_killed_at_any_moment_leaves_exactly_one_working_key`,
`faults::a_backup_killed_at_any_moment_leaves_no_partial_copy_under_its_name`, `faults::two_master_key_rotations_at_once_leave_one_winner`.

## The master key may have been copied

1. *(offline)* `guardchange server rotate-master-key --data-dir $D --master-key-file $K --new-master-key-file <new>
   [--anchor-file $A]`. It re-wraps every data key and re-chains the audit log in one transaction, and with an anchor
   it checks the anchor first and re-anchors after.
2. Start the server with the new key; destroy the old one (keep it only to read backups taken before the rotation).
3. If the database file or a backup may have been copied together with the key, the values are exposed: rotate the
   secrets themselves.

Evidence: `master_key_rotation_*`, `e2e::full_lifecycle_over_http`, `e2e::a_database_rolled_back_behind_its_anchor_is_refused`.

## Storage is corrupted

`server check` names what is damaged. A damaged value fails closed (`integrity_error`) and does not affect other
secrets. A file that is not a database is refused at open.

1. *(offline)* `guardchange server check --data-dir $D --master-key-file $K` to see the extent.
2. `guardchange server verify-backup` on the newest backup. Work back until one verifies.
3. Restore it (operations.md, *Backup and restore*), then run `server check`. With an anchor, the restored database
   is older than the anchor and is refused until `guardchange server anchor --reset --reason "restored <backup>
   after <incident>"` (audited).
4. Redo what happened after the backup. The audit log of the damaged database, if it still verifies up to a point,
   lists those operations. Revoke again any version that was revoked after the backup was taken.

Evidence: `corrupted_storage_fails_closed_and_is_reported`, `emergency_revocation_and_backup_restore`,
`e2e::a_backup_is_verified_without_being_changed`, `e2e::a_database_rolled_back_behind_its_anchor_is_refused`.

## An upgrade failed or was interrupted

Each migration and its one-time re-seal run in one transaction. An upgrade that fails or is interrupted leaves the
database at its old schema, and the old binary still opens it. An upgrade with the wrong key changes nothing.

1. Read the error. `wrong_master_key`: pass the right `--master-key-file`. `integrity_error` while sealing: the
   database was tampered with before the upgrade (ADR-012, ADR-016); restore the pre-upgrade backup.
2. To go back after a successful upgrade, restore the backup taken before it: older binaries refuse a newer schema
   (`schema_too_new`).

Evidence: `a_sealed_database_cannot_be_passed_off_as_a_1_0_upgrade` (a refused upgrade leaves schema 5),
`migrations_apply_once_and_refuse_newer_databases`, `a_schema_6_seal_is_extended_only_when_intact_and_genuine`, CI job
`upgrade` (the published 1.0.0, 1.1.0 and 1.2.0 binaries; the pre-upgrade backup reopens with the old binary).

## A rotation failed or is stuck

- `guardchange rotation status <path>` shows the state and which consumers have not adopted.
- A provider rotation that failed after staging stays staged. Rerun `rotation run` to resume with the same value, or
  `rotation cancel`.
- `rotation cancel` restores the previous version as current.
- When a consumer will never adopt, `rotation complete --force --reason ...` revokes the old version anyway and
  records the stragglers. Protected secrets need a second identity's approval.
- Rotation steps survive a server restart between them.

Evidence: `rotation_steps_survive_a_restart_between_them`,
`cancel_restores_the_old_version_and_rotations_are_exclusive_and_idempotent`,
`forced_completion_records_reason_and_stragglers`, `adoption_deadline_is_reported_and_audited_once_but_never_revokes`,
`protected_secrets_need_a_second_identity_or_audited_break_glass`.

## A token or identity is compromised

1. `guardchange token revoke <id>`. This also revokes the tokens it issued for itself. Or `guardchange identity
   disable <name>`, which stops every token of that identity.
2. Review what it did: `guardchange audit list --json`, filtered on `actor` (for example with `jq`). Rotate the secrets it could read
   (`guardchange access inspect <identity>`). `guardchange access review` shows when its grants were last used
   through audited operations (reads of lists and staged versions are not seen, so absence is not proof).

Evidence: `tokens_expire_revoke_and_follow_their_identity`, `revoking_a_token_revokes_the_tokens_it_issued_for_itself`,
`grants_expire_and_access_inspect_explains`.

## A secret value leaked

1. `guardchange secret rotate <path>`: consumers fetch the new version, and the old one is revoked once they have all
   adopted it (`rotation complete`).
2. If the old value must stop working now, use `rotation complete --force --reason ...`, or `secret revoke <path>`
   for the whole secret. Protected secrets need an approval or an audited break-glass.

Evidence: `revocation_waits_for_every_consumer_to_adopt`, `emergency_revocation_and_backup_restore`,
`protected_secrets_need_a_second_identity_or_audited_break_glass`.

## Admin access is lost

*(offline)* `guardchange server issue-token <admin> --data-dir $D --master-key-file $K`. It issues an audited
recovery token for an existing identity. It refuses while the seal is broken.

Evidence: `an_operator_reseal_does_not_legitimize_planted_tokens` (recovery token after a re-seal, refused before).

## Tampering was detected (`authz_tampered`)

The database file was changed outside GuardChange: identities, grants, tokens, approvals, or the lifecycle state
(versions, consumers, rotations). The server refuses to start and requests fail closed.

1. *(offline)* `guardchange server check` names the problem.
2. Prefer restoring the newest verified backup.
3. If you must keep this database, review every sealed row first, including adoption evidence and version states.
   Then run `guardchange server reseal --reason ...` (audited). A planted trigger or view cannot be re-sealed:
   restore a backup.

Evidence: `a_database_writer_cannot_change_authorization`, `a_database_writer_cannot_change_lifecycle_state`,
`a_planted_trigger_or_view_is_refused_before_it_can_run`, `e2e::full_lifecycle_over_http` (check, refusal, re-seal).

## The database was rolled back (the anchor refuses it)

An older copy of the database replaced the current one. Possible causes:
- a restore by mistake;
- a snapshot rollback;
- someone undoing revocations.

1. Find out why. If nobody restored a backup on purpose, treat it as an incident.
2. Restore the newest backup, or keep this database and accept it with `guardchange server anchor --reset --reason
   ...` (audited, with the old anchor recorded).

If the anchor file itself was lost or damaged, the server refuses to start. Recreate the anchor with
`server anchor --reset --reason ...`.

**With an audit witness (ADR-022)** the reset in step 2 refuses while the witness holds entries newer than the
database. The refusal names those entries and records nothing in the audit log. The server's credential cannot remove
them; that is the point:
1. A bucket administrator confirms the restore was intended, then removes (or moves to an archive prefix) the entries
   whose sequence number is above the head the refusal names.
2. Run `server anchor --reset --reason ...` again. It is audited, and the server starts.

If the server refuses to start because the witness is unreachable, fix the network or the storage, then start it
again. Do not switch to `--anchor-file` to get around it: that drops the protection the witness provides. If the
witness prefix was emptied (by a bucket administrator, or the configuration was pointed at a new prefix), `server
anchor --reset --reason ...` writes a new first entry. If nobody on your side did that, treat it as an incident:
compare the old prefix's newest entry with the live log (operations.md, *Audit witness*, "What it does not stop").

Evidence: `e2e::a_database_rolled_back_behind_its_anchor_is_refused`, `an_anchor_detects_rollback_truncation_and_rewrites`,
`scripts/test-witness.sh` (CI `witness`).
