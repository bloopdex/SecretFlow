// GuardChange dashboard. Reads the /v1 API with the operator's token; never requests a secret value.
// Every piece of server data reaches the page through textContent (el() below), never as HTML.

const TOKEN_KEY = "guardchange.token";
const main = document.getElementById("main");

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === undefined || c === null || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function api(path, body) {
  const headers = { authorization: `Bearer ${sessionStorage.getItem(TOKEN_KEY) ?? ""}` };
  if (body !== undefined) headers["content-type"] = "application/json";
  const res = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: "no-store",
  });
  const data = await res.json().catch(() => null);
  if (res.status === 401) {
    signOut("Your session is no longer valid. Sign in again.");
    throw new ApiError(401, "unauthenticated", "signed out");
  }
  if (!res.ok) throw new ApiError(res.status, data?.error?.code ?? "http_error", data?.error?.message ?? res.statusText);
  return data;
}

// ----- formatting ---------------------------------------------------------------------------------------------------

const time = (ts) => (ts ? new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC" : "—");
const version = (v) => (v === null || v === undefined ? "—" : `v${v}`);
const TONES = {
  ok: ["ok", "active", "current", "completed", "executed", "acknowledged", "adopted", "intact"],
  warn: ["none", "staged", "adopting", "pending", "fetched", "expiring", "stale_secret", "stuck_rotation", "inactive_consumer"],
  bad: ["revoked", "expired", "denied", "rejected", "failed", "broken", "overdue_rotation", "EXPIRED", "error", "conflict"],
};
function badge(text) {
  const tone = Object.keys(TONES).find((t) => TONES[t].includes(text)) ?? "";
  return el("span", { class: `badge ${tone}` }, String(text).replaceAll("_", " "));
}
const seen = (v, at) => (v ? `${version(v)} · ${time(at)}` : "never");
const secretLink = (path) => el("a", { href: `#/secret/${path}`, class: "mono" }, path);

function table(headers, rows, emptyText) {
  if (rows.length === 0) return el("p", { class: "empty", role: "status" }, emptyText);
  return el(
    "div",
    { class: "scroll" },
    el(
      "table",
      {},
      el("thead", {}, el("tr", {}, headers.map((h) => el("th", { scope: "col" }, h)))),
      el("tbody", {}, rows.map((r) => el("tr", {}, r.map((c) => el("td", {}, c))))),
    ),
  );
}

function adoption(r) {
  const label = `${r.consumers_adopted}/${r.consumers_total} adopted`;
  return el(
    "span",
    {},
    el("meter", { min: 0, max: Math.max(r.consumers_total, 1), value: r.consumers_adopted, "aria-label": label }),
    label,
  );
}

/** Loads optional data: a 403 becomes a permission note instead of breaking the page. */
async function optional(path, what) {
  try {
    return { data: await api(path) };
  } catch (e) {
    if (e.status === 403 || e.status === 404) return { note: el("p", { class: "note" }, `${what} needs more permissions.`) };
    throw e;
  }
}

// ----- views --------------------------------------------------------------------------------------------------------

async function overview() {
  const st = await api("/v1/status");
  const chain = await optional("/v1/audit/verify", "The audit chain status");
  const findings = [
    ...st.expiring.map((e) => [badge(e.expired ? "expired" : "expiring"), secretLink(e.path), `${version(e.version)} expires ${time(e.expires_at)}`, time(e.expires_at)]),
    ...st.posture.map((f) => [badge(f.kind), secretLink(f.path), f.detail, time(f.since)]),
  ];
  return [
    el("h1", {}, "Overview"),
    el("p", { class: "sub" }, `Signed in as ${st.identity} (${st.kind}) · server ${st.server_version} · schema ${st.schema_version}`),
    el(
      "dl",
      { class: "stats" },
      [
        ["Visible secrets", st.visible_secrets],
        ["Open rotations", st.open_rotations.length],
        ["Findings", findings.length],
        ["Audit events", chain.data ? chain.data.events : "—"],
      ].map(([k, v]) => el("div", { class: "stat" }, el("dt", {}, k), el("dd", {}, v))),
    ),
    chain.note ??
      (chain.data.ok
        ? el("p", { class: "ok-line" }, `Audit chain intact: ${chain.data.events} events, head #${chain.data.head_seq}.`)
        : el("p", { class: "alert", role: "alert" }, `Audit chain BROKEN at event #${chain.data.first_failure}: ${chain.data.problem}`)),
    el("h2", {}, "Findings"),
    table(["Kind", "Secret", "Detail", "Since"], findings, "No findings: nothing stale, stuck, overdue, expiring or silent."),
    el("h2", {}, "Open rotations"),
    table(
      ["Secret", "Versions", "State", "Adoption", "Waiting for", "Adopt by"],
      st.open_rotations.map((r) => [
        secretLink(r.path),
        `${version(r.from_version)} → ${version(r.to_version)}`,
        badge(r.state),
        adoption(r),
        r.pending.join(", ") || "—",
        time(r.adopt_by),
      ]),
      "No rotation in progress.",
    ),
  ];
}

async function secrets() {
  const list = await api("/v1/secrets");
  const rows = (filter) =>
    list
      .filter((s) => s.path.includes(filter))
      .map((s) => [
        secretLink(s.path),
        s.environment,
        version(s.current_version),
        badge(s.state),
        s.approval_required ? badge("protected") : "—",
        s.max_age_days ? `${s.max_age_days} d` : "—",
        time(s.updated_at),
      ]);
  const headers = ["Path", "Environment", "Current", "State", "Approval", "Max age", "Updated"];
  const holder = el("div", {}, table(headers, rows(""), "No secrets visible to you."));
  const search = el("input", {
    type: "search",
    "aria-label": "Filter secrets by path",
    placeholder: "Filter by path",
    oninput: (e) => holder.replaceChildren(table(headers, rows(e.target.value.trim()), "No secret matches this filter.")),
  });
  return [el("h1", {}, "Secrets"), el("p", { class: "sub" }, `${list.length} visible`), el("div", { class: "toolbar" }, search), holder];
}

// The server's path grammar. Checking it here keeps a crafted link (`#/secret/a%3Avalue`) from turning the detail
// request into a value read.
const SECRET_PATH = /^(?!\.\.?(\/|$))[a-z0-9_.-]+(\/(?!\.\.?(\/|$))[a-z0-9_.-]+)*$/;

async function secret(path) {
  if (!SECRET_PATH.test(path)) throw Object.assign(new Error("not a secret path"), { status: 404 });
  const s = await api(`/v1/secrets/${path.split("/").map(encodeURIComponent).join("/")}`);
  const r = s.rotation;
  return [
    el("h1", { class: "mono" }, s.path),
    el(
      "p",
      { class: "sub" },
      [s.environment, s.description, `owner ${s.owner}`, s.approval_required ? "protected (two-person approval)" : null]
        .filter(Boolean)
        .join(" · "),
    ),
    el("p", { class: "note" }, "Values are never shown here. Use the CLI (guardchange secret get) with a token that may read."),
    el("h2", {}, "Rotation"),
    r
      ? table(
          ["Versions", "State", "Adoption", "Waiting for", "Reason", "Adopt by", "Started"],
          [[`${version(r.from_version)} → ${version(r.to_version)}`, badge(r.state), adoption(r), r.pending.join(", ") || "—", r.reason || "—", time(r.adopt_by), time(r.created_at)]],
          "",
        )
      : el("p", { class: "empty" }, "No rotation yet."),
    el("h2", {}, "Versions"),
    table(
      ["Version", "State", "Created by", "Created", "Expires"],
      s.versions.map((v) => [version(v.number), badge(v.state), v.created_by, time(v.created_at), time(v.expires_at)]),
      "No versions.",
    ),
    el("h2", {}, "Consumers"),
    table(
      ["Identity", "Registered", "Fetched", "Acknowledged", "Evidence for current"],
      s.consumers.map((c) => [
        c.identity,
        c.explicit ? "explicit" : "observed",
        seen(c.last_fetched_version, c.last_fetched_at),
        seen(c.last_acked_version, c.last_acked_at),
        badge(c.evidence),
      ]),
      "No consumers registered or observed. Revocation does not wait for anyone.",
    ),
  ];
}

async function rotations() {
  const list = await api("/v1/rotations?limit=200");
  return [
    el("h1", {}, "Rotations"),
    el("p", { class: "sub" }, "Most recent first. Revocation of the old version waits for every registered consumer."),
    table(
      ["#", "Secret", "Versions", "State", "Adoption", "Reason", "By", "Updated"],
      list.map((r) => [
        String(r.id),
        secretLink(r.path),
        `${version(r.from_version)} → ${version(r.to_version)}`,
        [badge(r.state), r.forced ? [" ", badge("forced")] : null],
        adoption(r),
        r.reason || "—",
        r.initiated_by,
        time(r.updated_at),
      ]),
      "No rotations yet.",
    ),
  ];
}

async function approvals() {
  const list = await api("/v1/approvals");
  const status = el("div", { role: "status", "aria-live": "polite" });
  const decide = (a, verb) => async () => {
    const what = `${verb} request #${a.id}: ${a.operation} on ${a.path}?`;
    if (!window.confirm(what)) return;
    try {
      await api(`/v1/approvals/${a.id}:${verb}`, {});
      await route();
    } catch (e) {
      status.replaceChildren(el("p", { class: "alert", role: "alert" }, `${e.code}: ${e.message}`));
    }
  };
  return [
    el("h1", {}, "Approvals"),
    el("p", { class: "sub" }, "Protected secrets need a second identity to approve revocation, forced completion and unprotecting."),
    status,
    table(
      ["#", "Secret", "Operation", "Reason", "Requested by", "State", "Decided by", "Expires", ""],
      list.map((a) => [
        String(a.id),
        secretLink(a.path),
        a.version ? `${a.operation} ${version(a.version)}` : a.operation,
        a.reason,
        a.requested_by,
        badge(a.state),
        a.decided_by ?? "—",
        time(a.expires_at),
        a.state === "pending"
          ? el(
              "span",
              { class: "actions" },
              el("button", { type: "button", class: "danger", onclick: decide(a, "approve") }, "Approve"),
              el("button", { type: "button", class: "quiet", onclick: decide(a, "reject") }, "Reject"),
            )
          : "",
      ]),
      "No approval requests.",
    ),
  ];
}

async function access() {
  const ids = await optional("/v1/identities", "Listing identities");
  const grants = await optional("/v1/grants", "Listing grants");
  return [
    el("h1", {}, "Access"),
    el("p", { class: "sub" }, "Identities and grants. Explain a decision with: guardchange access inspect IDENTITY --path PATH"),
    el("h2", {}, "Identities"),
    ids.note ??
      table(
        ["Name", "Kind", "Status", "Created"],
        ids.data.map((i) => [i.name, i.kind, badge(i.disabled ? "disabled" : "active"), time(i.created_at)]),
        "No identities.",
      ),
    el("h2", {}, "Grants"),
    grants.note ??
      table(
        ["#", "Identity", "Actions", "Path pattern", "Environment", "Expires"],
        grants.data.map((g) => [String(g.id), g.identity, g.actions.join(", "), el("span", { class: "mono" }, g.path), g.environment ?? "any", time(g.expires_at)]),
        "No grants.",
      ),
  ];
}

async function audit() {
  const chain = await optional("/v1/audit/verify", "Reading the audit log");
  if (chain.note) return [el("h1", {}, "Audit"), chain.note];
  const v = chain.data;
  const events = await api(`/v1/audit?after=${Math.max(0, v.head_seq - 200)}&limit=200`);
  return [
    el("h1", {}, "Audit"),
    v.ok
      ? el("p", { class: "ok-line" }, `Chain intact: ${v.events} events. Anchor: head #${v.head_seq}, MAC ${v.head_mac.slice(0, 16)}…`)
      : el("p", { class: "alert", role: "alert" }, `Chain BROKEN at event #${v.first_failure}: ${v.problem}`),
    el("h2", {}, "Latest 200 events"),
    table(
      ["#", "Time", "Actor", "Action", "Target", "Outcome", "Detail"],
      events.reverse().map((a) => [
        String(a.seq),
        time(a.at),
        a.actor,
        el("span", { class: "mono" }, a.action),
        el("span", { class: "mono" }, a.target),
        badge(a.outcome),
        el("span", { class: "detail mono" }, JSON.stringify(a.detail)),
      ]),
      "No events.",
    ),
  ];
}

// ----- shell --------------------------------------------------------------------------------------------------------

const ROUTES = { "": overview, secrets, rotations, approvals, access, audit };

function signIn(message) {
  const input = el("input", { id: "token", type: "password", autocomplete: "off", required: true, spellcheck: "false" });
  main.replaceChildren(
    el(
      "form",
      {
        class: "signin",
        onsubmit: (e) => {
          e.preventDefault();
          sessionStorage.setItem(TOKEN_KEY, input.value.trim());
          route();
        },
      },
      el("h1", {}, "Sign in"),
      message ? el("p", { class: "alert", role: "alert" }, message) : null,
      el("label", { for: "token" }, "Access token"),
      input,
      el("p", { class: "sub" }, "Kept in this tab only and cleared when it closes. The dashboard never shows secret values."),
      el("button", { type: "submit" }, "Sign in"),
    ),
  );
  document.getElementById("nav").hidden = true;
  document.getElementById("signout").hidden = true;
  document.getElementById("who").textContent = "";
  input.focus();
}

function signOut(message) {
  sessionStorage.removeItem(TOKEN_KEY);
  signIn(message);
}

async function route() {
  if (!sessionStorage.getItem(TOKEN_KEY)) return signIn();
  const hash = decodeURIComponent(location.hash.replace(/^#\/?/, ""));
  const [name, ...rest] = hash.split("/");
  const view = name === "secret" ? () => secret(rest.join("/")) : ROUTES[name] ?? overview;
  document.getElementById("nav").hidden = false;
  document.getElementById("signout").hidden = false;
  for (const a of document.querySelectorAll("nav a")) {
    const target = a.getAttribute("href").replace(/^#\/?/, "");
    if (target === name || (name === "secret" && target === "secrets")) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  main.setAttribute("aria-busy", "true");
  main.replaceChildren(el("p", { class: "sub", role: "status" }, "Loading…"));
  try {
    const nodes = await view();
    main.replaceChildren(...nodes.flat());
    const who = await api("/v1/status").catch(() => null);
    if (who) document.getElementById("who").textContent = `${who.identity} · ${who.kind}`;
  } catch (e) {
    if (e.status === 401) return;
    main.replaceChildren(
      el("h1", {}, "Could not load this view"),
      el("p", { class: "alert", role: "alert" }, e.status === 404 ? "Not found, or not visible to you." : `${e.code ?? "error"}: ${e.message}`),
    );
  } finally {
    main.removeAttribute("aria-busy");
    main.focus();
  }
}

document.getElementById("signout").addEventListener("click", () => signOut("Signed out."));
window.addEventListener("hashchange", route);
route();
