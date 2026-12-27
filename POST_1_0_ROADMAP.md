# Post-1.0 roadmap

The plan for the post-1.0 security and stabilization phase. The starting state is in POST_1_0_AUDIT.md; progress
and evidence are in POST_1_0_STATUS.md. Versioning rules for the phase:

- 1.0.x is for fixes only;
- 1.x is for compatible capabilities;
- 2.0.0 only for an approved breaking change with an ADR. None is planned or needed.

| # | Work | Release | State |
|---|---|---|---|
| 1 | Verify the real state; triage CodeQL; enable Dependabot alerts | — | done |
| 2 | Sealed authorization state (ADR-012), with upgrade, rollback, negative and recovery tests | 1.1.0 | done |
| 3 | Windows owner-only ACLs (ADR-013), verified on Windows CI | 1.1.0 | done |
| 4 | Second independent security review; fix every confirmed finding | 1.1.0 | done |
| 5 | Operator walkthrough of the 22 lifecycle steps and failure scenarios | — | done (Windows; Linux and macOS through e2e in CI) |
| 6 | Installation and service guidance (systemd, Windows) | 1.1.0 docs | done (guidance only; no Windows service integration) |
| 7 | Benchmarks rerun with the seal | — | done |
| 8 | Naming: alternatives and a recommendation | owner decision | recommendation written |
| 9 | Proposals: external anchor, OIDC, dynamic PostgreSQL, signed records | later 1.x | written, not implemented |
| 10 | Documentation matches the implementation | 1.1.0 | done |
| 11 | GitHub repository quality review | — | see STATUS |
| 12 | Release 1.1.0 | 1.1.0 | see STATUS |
| 13 | BloopLab records: Logseq, completion handoff, SOT change proposal | — | see STATUS |

## After this phase (each needs the owner's go-ahead)

1. Rename, if approved (docs/project/naming.md): trademark check, then a 1.x release with the old CLI name kept as
   an alias.
2. Publish to crates.io and npm under the decided name.
3. An external audit anchor (docs/project/proposals.md §3): closes the last ADR-012 gap.
4. OIDC workload identity (§2).
5. Dynamic PostgreSQL credentials (§1), once CI has a PostgreSQL service container.
