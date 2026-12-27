# ADR-006: One deny-by-default policy function with explainable decisions

- Status: accepted (2026-12-27)

**Context.** Authorization bugs are the most likely way a secrets manager fails.

**Decision.** `policy::authorize(identity, grants, action, secret, now) -> Decision` is a pure function and the only
authorization path. Grants are (actions, path pattern, optional environment, optional expiry). Patterns match on whole
segments: exact, `*` (one segment), `**` (rest). The decision carries the reason and the matching grant.

**Why.** One function can be property-tested exhaustively; explainable decisions power `access inspect`.

**Trade-offs.** No arbitrary ABAC expressions (attributes are limited to environment and time); approval workflows will
be a separate layer on top, not inside the pure function.

**Alternatives.** Embedding Cedar or OPA/Rego (powerful, but a second language to audit for a small grant model).

**Revisit when** grants need attributes beyond path, environment and time.
