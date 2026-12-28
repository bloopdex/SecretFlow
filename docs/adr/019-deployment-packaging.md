# ADR-019: Deployment packaging: systemd units, a container image, no native Windows service

- Status: accepted (2026-12-28, for 1.4.0)

**Context.** Operators had binaries, a systemd snippet in operations.md, and advice. Nothing tested that the server
runs under a hardened service manager or in a container, and there was no backup automation. Four real problems:
- an untested unit can silently break on a hardening directive (a blocked system call kills the process);
- container users had to write their own image, usually as root with the key in the data volume;
- backups depended on each operator writing a script, and verifying them was easy to forget;
- Windows had no service-manager story beyond advice.

**Decision.**
- **`deploy/systemd/`**:
  - `guardchange.service`:
    - no capabilities, `ProtectSystem=strict`, a private `/tmp`, devices and users;
    - a system-call allow-list (blocked calls fail with EPERM instead of killing the process);
    - `UMask=0077`, and a state directory with mode 0700.
  - `guardchange-backup.service` and `.timer`: daily backup, `verify-backup` on that copy, then retention; a
    failed verification deletes nothing.
  - The CI job `systemd` runs `scripts/test-systemd.sh` on a real systemd and requires a `systemd-analyze security`
    exposure of 2.0 or lower.
- **Container image** (`Dockerfile`):
  - a multi-stage build onto distroless `cc-debian12:nonroot`, run as the numeric `65532:65532`;
  - `/data` and `/keys` as separate volumes, both owned by `nonroot` with mode 0700;
  - TLS or a declared proxy required, as on any host.
  - The CI job `container` runs `scripts/test-container.sh`. The release workflow runs it again on the exact image
    it then pushes to `ghcr.io/bloopdex/guardchange`, under the repository owner's namespace and with the
    workflow token. `X.Y.Z` is always pushed; `X.Y`, `X` and `latest` only when the release is the newest of
    that line. The release workflow accepts plain `X.Y.Z` versions only.
  - The archives and the GitHub release wait for the image job.
- **`GUARDCHANGE_BEHIND_TLS_PROXY`** for `--behind-tls-proxy`, so units and containers configure everything through
  the environment. It is parsed strictly as true or false: a typo is a usage error, never read as true.
- **`server run` writes the anchor at startup** and refuses to start when it cannot: a hardened unit without
  `ReadWritePaths` for the anchor's directory would otherwise leave rollback detection silently stale.
- **No native Windows service.** Answering the Service Control Manager needs a Windows-only dependency (the
  `windows-service` crate), a second run path through the service dispatcher, and install and uninstall commands.
  For a single-node server whose operations are crash-safe transactions, the Task Scheduler or an existing service
  wrapper gives the same result:
  - start at boot;
  - restart on failure;
  - Ctrl-C to drain, with a hard stop safe too.
  - Reconsider if Windows deployments ask for SCM integration (event log, service recovery actions).

**Alternatives.**
- *A HEALTHCHECK in the image.* Distroless has no HTTP client. A `guardchange probe` command would exist only for
  Docker's healthcheck; Kubernetes and load balancers probe over HTTP. Deferred.
- *An image based on scratch or Alpine.* glibc builds and aws-lc-rs are simplest on Debian; distroless keeps the
  surface minimal without a shell.
- *Third-party build and push actions.* The `docker` CLI on the runner builds, tests and pushes; no extra actions
  need pinning.
- *Signing images (cosign) and SBOMs.* Worth doing together with provenance for the archives. Deferred to the
  packaging milestone, with registry publishing.

**Consequences.**
- Every release has a tested image. The units are tested on each change, and backups are automated and verified
  by default.
- The GHCR package visibility is a repository-owner setting. If the first push creates it private, an owner must
  make it public once; this is recorded as a release-verification step.
