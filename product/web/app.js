// VERITRACE laboratory console. Every value shown comes from the live API; nothing is synthetic.
// Data is rendered with textContent only (no HTML injection). The bearer token is kept in memory.
// Section IDs and names are the sixteen canonical DASH sections (prototypes/frontend/src/app/sections.ts).

const SECTIONS = [
  ["DASH-01", "Command", "Overview", "partial", "M21, M23"],
  ["DASH-02", "Evidence Vault", "Evidence", "live", "M08"],
  ["DASH-03", "Evidence Provenance", "Evidence", "partial", "M10"],
  ["DASH-04", "Chain of Custody", "Evidence", "off", "M11"],
  ["DASH-05", "Incident Management", "Operations", "off", "M15"],
  ["DASH-06", "SOC", "Operations", "off", "M13, M14"],
  ["DASH-07", "Threat Intelligence", "Operations", "off", "M16, M17"],
  ["DASH-08", "Artificial Intelligence", "Operations", "off", "M18, M19, M20"],
  ["DASH-09", "Registry", "Trust & Verification", "live", "M12"],
  ["DASH-10", "Independent Verification", "Trust & Verification", "live", "M22"],
  ["DASH-11", "Reports", "Trust & Verification", "partial", "M23"],
  ["DASH-12", "Audit", "Trust & Verification", "live", "M11, M23"],
  ["DASH-13", "Assets", "Administration", "off", "M04"],
  ["DASH-14", "Organizations", "Administration", "off", "M02"],
  ["DASH-15", "Users and Roles", "Administration", "live", "M01, M03"],
  ["DASH-16", "System Health", "Administration", "live", "M24"],
];
const GROUPS = ["Overview", "Evidence", "Operations", "Trust & Verification", "Administration"];

const state = { token: null, me: null, section: "DASH-02", selected: null, ready: null };

// ------------------------------------------------------------------ helpers
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const can = (op) => state.me && state.me.operations.includes(op);
const short = (s, n = 12) => (s ? String(s).slice(0, n) + (String(s).length > n ? "…" : "") : "—");
const fmt = (t) => (t ? new Date(t).toISOString().replace("T", " ").slice(0, 19) + "Z" : "—");

const TONE = {
  VERIFIED: "ok", VALID: "ok", CONFIRMED_COMMITMENT: "ok", PUBLISHED: "ok", RELEASED: "ok", APPROVED: "ok",
  SUCCESS: "ok", UP: "ok", CURRENT: "ok", PROVISIONED: "ok", PINNED: "ok", ANCHORED: "ok", COMPLETED: "ok",
  FAILED: "bad", INVALID: "bad", UNTRUSTED: "bad", REJECTED: "bad", DOWN: "bad", DENIED: "bad", WRONG_CHAIN: "bad",
  AMBIGUOUS: "warn", AMBIGUOUS_EXTERNAL_OUTCOME: "warn", MANUAL_REVIEW: "warn", RECONCILIATION_REQUIRED: "warn",
  INCONCLUSIVE: "warn", INDETERMINATE: "warn", UNAVAILABLE: "warn", MISSING: "warn", BLOCKED: "warn",
  BLOCKED_DEPENDENCY: "warn", UP_TEST_DOUBLE: "warn", UNPINNED: "warn", CONFLICT: "warn", HOLD: "warn",
  SIMULATED_COMMITMENT_TEST_DOUBLE: "warn", VERIFIED_SIMULATED: "warn", TEST_DOUBLE: "warn",
  UNDECLARED_UPSTREAM_NOT_CONFIRMED: "warn", UNDECLARED: "warn", UPSTREAM_IDENTITY_CONFLICT: "bad", GENUINE_LAB: "ok",
  PENDING_REGISTRATION: "info", PENDING_VERIFICATION: "info", SUBMITTED: "info", QUEUED: "info", LEASED: "info",
  DURABLE: "info", APPROVAL_PENDING: "info", PENDING: "info", SEALED: "info", RETRY_WAIT: "info", RECONCILE: "info",
  // MEC04: never green for pending, ambiguous, legacy or simulated evidence.
  LEGACY_UNBOUND_NOT_CONFIRMED: "warn", VERIFIED_LEGACY_SCOPE: "warn", LEGACY_SCOPE: "warn", SIMULATED: "warn",
  CONFIRMATION_PENDING: "info", INSUFFICIENT: "info", MINED: "info", CONFIRMED_LAB_POLICY: "info",
  RECEIPT_UNAVAILABLE: "warn", REORGANIZED_OR_CONTRADICTORY: "warn", INCOMPLETE_PINS: "warn", NOT_EVALUATED: "neutral",
  TRANSACTION_REVERTED: "bad", REVERTED: "bad", WRONG_GENESIS: "bad", WRONG_TRANSACTION: "bad", WRONG_EVENT: "bad",
  WRONG_VERSION: "bad", WRONG_CONTRACT: "bad", REGISTRY_MISMATCH: "bad", DIFFERS_FROM_PIN: "bad", MATCHES_PIN: "ok",
};
const badge = (s) => h("span", { class: `badge b-${TONE[s] || "neutral"}` }, s ?? "—");
// Evidence observed only against the labelled TEST DOUBLE is never shown with a positive tone.
const simBadge = (s, simulated) => simulated && TONE[s] === "ok"
  ? h("span", { class: "badge b-warn", title: "observed against the labelled TEST DOUBLE" }, `${s} [TEST DOUBLE]`) : badge(s);
const DIM_LABEL = { local_evidence_integrity: "Local evidence integrity", signature_validity: "Signature validity",
  registry_submission: "Registry submission", registry_receipt: "Receipt verification", event_binding: "Event binding",
  network_identity: "Network identity", confirmation: "Confirmation status", final_disposition: "Final disposition" };

async function api(method, path, body, raw = false) {
  const headers = {};
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  let payload = body;
  if (body && !(body instanceof Blob) && !(body instanceof ArrayBuffer)) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const r = await fetch(path, { method, headers, body: payload });
  if (r.status === 401 && state.token) { state.token = null; state.me = null; render(); throw new Error("Session ended"); }
  if (raw) return r;
  const text = await r.text();
  const data = text ? JSON.parse(text) : null;
  if (!r.ok) {
    const e = new Error(data?.error?.message || `HTTP ${r.status}`);
    e.status = r.status; e.code = data?.error?.code; e.detail = data?.error?.detail;
    throw e;
  }
  return data;
}

function notice(msg, kind = "") { return h("div", { class: `notice ${kind}` }, msg); }
function errorBox(e) {
  const msg = e.status === 404 ? "Not found or not permitted for your role." :
    e.status === 403 ? "Your role does not grant this operation (canonical role-capability matrix)." : e.message;
  return notice(`${msg}${e.code ? ` [${e.code}]` : ""}`, "err");
}

// ------------------------------------------------------------------ shell
async function render() {
  const root = document.getElementById("root");
  root.replaceChildren();
  if (!state.token) return root.append(loginView());
  if (!state.ready) state.ready = await api("GET", "/health/ready").catch(() => null);
  const dbl = state.ready?.dependencies?.registry?.status === "UP_TEST_DOUBLE";
  const banner = document.getElementById("banner");
  banner.classList.toggle("double", dbl);
  banner.textContent = dbl
    ? "ISOLATED LABORATORY · Registry and chain are a TEST DOUBLE (not genuine Compellio) · synthetic evidence only"
    : "ISOLATED LABORATORY PROFILE · synthetic evidence only · not for production use";
  const navGroups = GROUPS.map((g) => [
    h("div", { class: "group" }, g),
    SECTIONS.filter((s) => s[2] === g).map(([id, name, , mode]) =>
      h("button", { class: `navitem ${state.section === id ? "active" : ""}`, "data-section": id,
        onclick: () => { state.section = id; render(); } },
        h("span", {}, name), h("span", { class: `tag ${mode}` }, mode === "off" ? "not connected" : mode))),
  ]);
  const nav = h("nav", {}, h("div", { class: "brand" }, "VERITRACE", h("small", {}, "Cyber Trust & Intelligence Platform")), navGroups);
  const sec = SECTIONS.find((s) => s[0] === state.section);
  const main = h("main", {},
    h("header", { class: "top" },
      h("div", {}, h("h1", {}, `${sec[1]}`), h("div", { class: "sub" }, `${sec[0]} · modules ${sec[4]}`)),
      h("div", { class: "row" },
        h("span", { class: "muted" }, `${state.me.display_name} · ${state.me.tenant} · ${state.me.roles.join(", ")}`),
        h("button", { class: "btn secondary", onclick: logout }, "Sign out"))),
    h("div", { id: "content" }, "Loading…"));
  root.append(h("div", { class: "shell" }, nav, main));
  const content = document.getElementById("content");
  try {
    content.replaceChildren(await (VIEWS[state.section] || notConnected)(sec));
  } catch (e) { content.replaceChildren(errorBox(e)); }
}

function loginView() {
  const t = h("input", { id: "tenant", value: "lab-alpha", autocomplete: "organization" });
  const u = h("input", { id: "username", autocomplete: "username" });
  const p = h("input", { id: "password", type: "password", autocomplete: "current-password" });
  const out = h("div");
  const submit = async (ev) => {
    ev.preventDefault();
    try {
      const r = await api("POST", "/api/v1/auth/login", { tenant: t.value, username: u.value, password: p.value });
      state.token = r.token; state.me = r.principal; render();
    } catch (e) { out.replaceChildren(errorBox(e)); }
  };
  return h("div", { class: "login card" }, h("h1", {}, "VERITRACE"),
    h("div", { class: "sub" }, "Isolated laboratory · authenticated access only"),
    h("form", { onsubmit: submit }, h("label", { for: "tenant" }, "Tenant"), t, h("label", { for: "username" }, "Username"), u,
      h("label", { for: "password" }, "Password"), p, h("div", { style: null }, h("br")),
      h("button", { class: "btn", type: "submit", id: "login" }, "Sign in")), out);
}

async function logout() { try { await api("POST", "/api/v1/auth/logout"); } catch { /* ignore */ } state.token = null; state.me = null; render(); }

function notConnected(sec) {
  return h("div", {}, notice(`${sec[0]} ${sec[1]} is not connected to a backend in this build. No data is displayed rather than ` +
    `fictional values. It remains in the canonical roadmap (modules ${sec[4]}) for Track B implementation.`, "info"));
}

// ------------------------------------------------------------------ DASH-01 Command (partial)
async function command() {
  const wrap = h("div");
  wrap.append(notice("Partial: shows live counts from the Evidence Vault and Registry only. Trust, risk and incident " +
    "summaries are not connected and are deliberately omitted.", "info"));
  if (!can("evidence.read")) return wrap.append(notice("Your role cannot read evidence metadata."), "") || wrap;
  const ev = (await api("GET", "/api/v1/evidence")).items;
  const by = (k) => ev.filter((e) => e.registry_status === k).length;
  wrap.append(h("div", { class: "grid" },
    ...[["Evidence items", ev.length], ["Published", ev.filter((e) => e.state === "PUBLISHED").length],
      ["Confirmed genuine commitments", by("CONFIRMED_COMMITMENT")],
      ["Simulated (test double)", by("SIMULATED_COMMITMENT_TEST_DOUBLE")], ["Pending / unverified", by("PENDING_REGISTRATION") + by("PENDING_VERIFICATION")],
      ["Ambiguous or review", by("AMBIGUOUS_EXTERNAL_OUTCOME") + by("RECONCILIATION_REQUIRED")], ["Local only", by("LOCAL_ONLY")]]
      .map(([k, v]) => h("div", { class: "card stat" }, h("div", { class: "v" }, v), h("div", { class: "k" }, k)))));
  return wrap;
}

// ------------------------------------------------------------------ DASH-02 Evidence Vault
async function vault() {
  const wrap = h("div");
  if (can("evidence.submit")) wrap.append(uploadCard());
  if (!can("evidence.read")) return wrap;
  const items = (await api("GET", "/api/v1/evidence")).items;
  const rows = items.map((e) => h("tr", { class: "click", "data-evidence": e.evidence_id,
    onclick: () => { state.selected = e.evidence_id; showEvidence(e.evidence_id); } },
    h("td", { class: "mono" }, short(e.evidence_id, 8)), h("td", {}, e.source_id), h("td", {}, e.original_name || "—"),
    h("td", { class: "mono" }, short(e.raw_sha256, 16)), h("td", {}, e.size_bytes), h("td", {}, badge(e.state)),
    h("td", {}, badge(e.registry_status)), h("td", {}, fmt(e.received_at))));
  wrap.append(h("div", { class: "card" }, h("table", {},
    h("thead", {}, h("tr", {}, ...["Evidence", "Source", "Name", "SHA-256 (exact bytes)", "Bytes", "State", "External commitment", "Received"].map((x) => h("th", {}, x)))),
    h("tbody", {}, rows.length ? rows : h("tr", {}, h("td", { colspan: 8, class: "muted" }, "No evidence in your authorized scope."))))),
    h("div", { id: "detail" }));
  if (state.selected) setTimeout(() => showEvidence(state.selected), 0);
  return wrap;
}

function uploadCard() {
  const file = h("input", { type: "file", id: "file" });
  const src = h("input", { id: "source", value: "lab-host-01" });
  const out = h("div");
  const go = async () => {
    if (!file.files[0]) return out.replaceChildren(notice("Choose a file."));
    const f = file.files[0];
    const key = "ui-" + crypto.randomUUID().replaceAll("-", "").slice(0, 20);
    const qs = new URLSearchParams({ source_id: src.value, media_type: (f.type || "application/octet-stream").toLowerCase(), filename: f.name });
    try {
      const r = await fetch(`/api/v1/evidence?${qs}`, { method: "POST", body: f,
        headers: { Authorization: `Bearer ${state.token}`, "Idempotency-Key": key } });
      const d = await r.json();
      if (!r.ok) throw Object.assign(new Error(d.error.message), { status: r.status, code: d.error.code });
      out.replaceChildren(notice(`Accepted: ${d.evidence_id} · SHA-256 ${d.raw_sha256} · state ${d.state}`, "info"));
      state.selected = d.evidence_id; setTimeout(render, 900);
    } catch (e) { out.replaceChildren(errorBox(e)); }
  };
  return h("div", { class: "card" }, h("h2", { style: null }, "Submit evidence (exact bytes, SHA-256 computed server-side)"),
    h("div", { class: "row" }, h("div", {}, h("label", {}, "Source identifier"), src), h("div", {}, h("label", {}, "File"), file),
      h("button", { class: "btn", id: "upload", onclick: go }, "Submit")), out);
}

async function showEvidence(id) {
  const box = document.getElementById("detail");
  if (!box) return;
  let d;
  try { d = await api("GET", `/api/v1/evidence/${id}`); } catch (e) { return box.replaceChildren(errorBox(e)); }
  const kv = (pairs) => h("div", { class: "kv" }, ...pairs.flatMap(([k, v]) => [h("div", { class: "k" }, k), h("div", { class: "mono" }, v)]));
  const actions = h("div", { class: "row" });
  const out = h("div");
  if (can("registry.request") && d.state === "PUBLISHED" && d.registry_status === "LOCAL_ONLY")
    actions.append(h("button", { class: "btn", id: "register", onclick: async () => {
      try { await api("POST", `/api/v1/evidence/${id}/commitments`); setTimeout(() => showEvidence(id), 1200); }
      catch (e) { out.replaceChildren(errorBox(e)); } } }, "Register commitment via gateway"));
  if (can("package.request") && d.state === "PUBLISHED")
    actions.append(h("button", { class: "btn secondary", id: "package", onclick: async () => {
      try { const p = await api("POST", `/api/v1/evidence/${id}/packages`); out.replaceChildren(notice(`Package ${p.package_id} prepared: ${p.state}. A different authorized principal must approve it (DASH-10/11).`, "info")); }
      catch (e) { out.replaceChildren(errorBox(e)); } } }, "Prepare verification package"));
  box.replaceChildren(h("div", { class: "card", id: "evidence-detail" }, h("h2", {}, `Evidence ${d.evidence_id}`),
    kv([["State", d.state], ["External commitment", d.registry_status], ["Raw SHA-256", d.raw_sha256], ["Size (bytes)", d.size_bytes],
      ["Media type", d.media_type], ["Source / stream / epoch", `${d.source_id} / ${d.stream_id} / ${d.epoch}`],
      ["Received", fmt(d.received_at)], ["Manifest SHA-256 (JCS)", d.manifest?.sha256 || "—"],
      ["Manifest key (lab)", d.manifest?.key_id || "—"], ["Chain position / head", d.chain ? `${d.chain.position} / ${d.chain.head}` : "—"],
      ["Merkle batch", d.batch ? `${d.batch.batch_id} · leaf ${d.batch.leaf_index}/${d.batch.size} · ${d.batch.state}` : "not yet batched"]]),
    h("h2", {}, "External commitments"),
    d.registry_intents.length ? h("table", {}, h("tbody", {}, ...d.registry_intents.map((i) =>
      h("tr", {}, h("td", {}, i.subject_type), h("td", {}, simBadge(i.state, i.upstream_kind !== "GENUINE_LAB")), h("td", {}, badge(i.upstream_kind)),
        h("td", { class: "muted" }, i.reason || ""), h("td", { class: "mono" }, i.tar_id || "—")))))
      : h("div", { class: "muted" }, "None requested. Local integrity only."),
    h("br"), actions, out,
    d.manifest ? h("details", {}, h("summary", {}, "Canonical manifest (exact RFC 8785 bytes)"), h("pre", {}, d.manifest.canonical_json)) : null));
}

// ------------------------------------------------------------------ DASH-03 Provenance (partial)
async function provenance() {
  const wrap = h("div", {}, notice("Partial: shows the cryptographic lineage of each evidence item (exact bytes → manifest → " +
    "epoch chain → Merkle batch → external commitments). The M10 typed provenance graph is not connected.", "info"));
  const items = (await api("GET", "/api/v1/evidence")).items.slice(0, 20);
  for (const e of items) {
    const d = await api("GET", `/api/v1/evidence/${e.evidence_id}`);
    const steps = [["original", short(d.raw_sha256, 16)], ["manifest", short(d.manifest?.sha256, 16)],
      ["chain", d.chain ? `#${d.chain.position} ${short(d.chain.head, 10)}` : "—"],
      ["batch", d.batch ? `${short(d.batch.root, 10)} (${d.batch.state})` : "—"],
      ...d.registry_intents.map((i) => [i.subject_type === "MERKLE_BATCH" ? "batch TAR" : "manifest TAR", i.state])];
    wrap.append(h("div", { class: "card" }, h("div", { class: "mono" }, d.evidence_id),
      h("div", { class: "row" }, ...steps.map(([k, v]) => h("span", {}, h("span", { class: "muted" }, k + ": "), TONE[v] ? badge(v) : h("span", { class: "mono" }, v), " → ")))));
  }
  return wrap;
}

// ------------------------------------------------------------------ DASH-09 Registry
async function registry() {
  const r = await api("GET", "/api/v1/registry/intents");
  const wrap = h("div");
  const rd = state.ready?.dependencies || {};
  wrap.append(h("div", { class: "card" }, h("div", { class: "kv" },
    h("div", { class: "k" }, "Gateway"), h("div", {}, r.configured ? badge(rd.registry?.status) : badge("NOT_CONFIGURED")),
    h("div", { class: "k" }, "Chain RPC"), h("div", {}, badge(rd.chain_rpc?.status), " ", rd.chain_rpc?.chain_id ? `chain ${rd.chain_rpc.chain_id}` : ""),
    h("div", { class: "k" }, "Contract identity"), h("div", {}, badge(rd.contract_identity_pin?.status)),
    h("div", { class: "k" }, "Network trust"), h("div", {}, badge(rd.chain_trust?.status), " genesis ", badge(rd.chain_trust?.genesis_observed),
      h("span", { class: "muted" }, ` · ${rd.chain_trust?.confirmation_policy || "—"} (min ${rd.chain_trust?.min_confirmations ?? "—"}; laboratory rule, not production finality)`)),
    h("div", { class: "k" }, "Rule"), h("div", { class: "muted" }, "A Registry 2xx is never treated as a commitment. VERIFIED requires a successful receipt, exactly one Updated(0, checksum) event in the creation transaction, the trusted genesis and contract code, matching Registry receipt routes and the confirmation policy."))));
  const rows = r.items.map((i) => h("tr", { class: "click", onclick: () => intentDetail(i.intent_id) },
    h("td", { class: "mono" }, short(i.intent_id, 8)), h("td", {}, i.subject_type), h("td", {}, simBadge(i.state, i.upstream_kind !== "GENUINE_LAB")),
    h("td", {}, badge(i.upstream_kind), " ", i.genuine_anchor ? badge("GENUINE_LAB") : h("span", { class: "muted" }, "not genuine")),
    h("td", { class: "muted" }, i.reason || ""), h("td", { class: "mono" }, short(i.tar_id, 30)), h("td", {}, i.registry_version ?? "—"), h("td", {}, fmt(i.updated_at))));
  wrap.append(h("div", { class: "card" }, h("table", {}, h("thead", {}, h("tr", {}, ...["Intent", "Subject", "State (SM-04)", "Upstream", "Reason", "TAR", "Version", "Updated"].map((x) => h("th", {}, x)))),
    h("tbody", {}, rows.length ? rows : h("tr", {}, h("td", { colspan: 8, class: "muted" }, "No commitment requests."))))), h("div", { id: "intent" }));
  return wrap;
}

async function intentDetail(id) {
  const d = await api("GET", `/api/v1/registry/intents/${id}`);
  const box = document.getElementById("intent");
  const out = h("div");
  const recon = can("registry.reconcile") && !["VERIFIED", "INVALID", "REJECTED"].includes(d.state) ?
    h("button", { class: "btn secondary", onclick: async () => { try { await api("POST", `/api/v1/registry/intents/${id}/reconcile`); out.replaceChildren(notice("Read-only reconciliation queued.", "info")); } catch (e) { out.replaceChildren(errorBox(e)); } } }, "Request reconciliation") : null;
  box.replaceChildren(h("div", { class: "card" }, h("h2", {}, `Intent ${d.intent_id}`),
    h("div", { class: "kv" }, ...[["State", simBadge(d.state, d.upstream_kind !== "GENUINE_LAB")], ["Upstream kind", badge(d.upstream_kind)],
      ["Genuine anchor", d.genuine_anchor ? "yes" : "no"], ["Reason", d.reason || "—"], ["Payload SHA-256", d.payload_sha256], ["TAR", d.tar_id || "—"], ["Writer scope", d.writer_scope]]
      .flatMap(([k, v]) => [h("div", { class: "k" }, k), h("div", { class: "mono" }, v)])),
    h("h2", {}, "Attempts and observations (SM-05)"),
    h("table", {}, h("tbody", {}, ...d.attempts.map((a) => h("tr", {}, h("td", {}, `#${a.attempt_no} ${a.kind}`), h("td", {}, badge(a.state)),
      h("td", {}, a.http_status ?? ""), h("td", { class: "muted" }, a.observations?.classification || a.error || a.observations?.outcome || ""),
      h("td", { class: "muted" }, a.observations?.upstream_identity || ""))))),
    h("h2", {}, "Assurance dimensions (shown separately; none implies another)"),
    h("table", { id: "assurance" }, h("tbody", {}, ...(d.assurance || []).map((x) => h("tr", { "data-dimension": x.dimension },
      h("td", {}, DIM_LABEL[x.dimension] || x.dimension), h("td", {}, badge(x.status)), h("td", { class: "muted" }, x.detail))))),
    h("h2", {}, "Bindings (ENT-EXT_BIND)"),
    h("table", {}, h("thead", {}, h("tr", {}, ...["Status", "Profile", "Chain", "Contract", "Index", "Block", "Transaction", "Receipt", "Log", "Confirmations"].map((x) => h("th", {}, x)))),
      h("tbody", {}, ...d.bindings.map((b) => { const sim = b.upstream_kind !== "GENUINE_LAB"; return h("tr", {},
        h("td", {}, simBadge(b.status, sim)), h("td", {}, badge(b.evidence_profile)), h("td", {}, `chain ${b.chain_id}`), h("td", { class: "mono" }, short(b.contract_address, 14)),
        h("td", {}, `index ${b.chain_index ?? "—"}`), h("td", {}, `block ${b.block_number ?? "—"}`), h("td", { class: "mono" }, short(b.tx_hash, 14) || "—"),
        h("td", {}, b.receipt_status ? simBadge(b.receipt_status, sim) : "—"), h("td", {}, b.log_index ?? "—"),
        h("td", {}, b.confirmation_status ? badge(b.confirmation_status) : "—", ` ${b.confirmations ?? ""}`)); }))), h("br"), recon, out,
    h("details", {}, h("summary", {}, "Exact submitted payload"), h("pre", {}, d.payload))));
}

// ------------------------------------------------------------------ DASH-10 / DASH-11 packages and verification
async function packagesView(sec) {
  const items = (await api("GET", "/api/v1/packages")).items;
  const wrap = h("div");
  if (sec[0] === "DASH-11") wrap.append(notice("Partial: verification packages (CAP-23-02) only. Incident, trust and adoption reports are not connected.", "info"));
  const rows = items.map((p) => h("tr", { class: "click", "data-package": p.package_id, onclick: () => packageDetail(p.package_id) },
    h("td", { class: "mono" }, short(p.package_id, 8)), h("td", { class: "mono" }, short(p.evidence_id, 8)), h("td", {}, badge(p.state)),
    h("td", { class: "mono" }, short(p.package_sha256, 16)), h("td", {}, p.includes_registry ? "yes" : "no"), h("td", {}, p.includes_merkle ? "yes" : "no"), h("td", {}, fmt(p.created_at))));
  wrap.append(h("div", { class: "card" }, h("table", {}, h("thead", {}, h("tr", {}, ...["Package", "Evidence", "State (SM-13)", "SHA-256", "Commitments", "Merkle proof", "Created"].map((x) => h("th", {}, x)))),
    h("tbody", {}, rows.length ? rows : h("tr", {}, h("td", { colspan: 7, class: "muted" }, "No packages. Prepare one from the Evidence Vault."))))), h("div", { id: "pkg" }));
  return wrap;
}

async function packageDetail(id, run = null) {
  const p = await api("GET", `/api/v1/packages/${id}`);
  const box = document.getElementById("pkg");
  const out = h("div");
  const acts = h("div", { class: "row" });
  if (can("package.approve") && p.state === "APPROVAL_PENDING")
    acts.append(h("button", { class: "btn", id: "approve", onclick: async () => { try { await api("POST", `/api/v1/packages/${id}/approve`); packageDetail(id); } catch (e) { out.replaceChildren(errorBox(e)); } } }, "Approve release (separate principal)"));
  if (can("package.release") && ["APPROVED", "RELEASED"].includes(p.state))
    acts.append(h("button", { class: "btn secondary", id: "download", onclick: async () => {
      const r = await api("GET", `/api/v1/packages/${id}/download`, null, true);
      if (!r.ok) return out.replaceChildren(notice(`Download refused (HTTP ${r.status})`, "err"));
      const url = URL.createObjectURL(await r.blob()); const a = h("a", { href: url, download: `veritrace-package-${id}.zip` }); a.click(); URL.revokeObjectURL(url); } }, "Download package"));
  if (can("package.verify"))
    acts.append(h("button", { class: "btn", id: "verify", onclick: async () => {
      out.replaceChildren(notice("Running the separately executable verifier…", "info"));
      try { const v = await api("POST", `/api/v1/packages/${id}/verify`); packageDetail(id, v); } catch (e) { out.replaceChildren(errorBox(e)); } } }, "Run independent verifier"));
  const children = [h("h2", {}, `Package ${p.package_id}`),
    h("div", { class: "kv" }, ...[["State", badge(p.state)], ["Package SHA-256", p.package_sha256], ["Approved", fmt(p.approved_at)], ["Released", fmt(p.released_at)]]
      .flatMap(([k, v]) => [h("div", { class: "k" }, k), h("div", { class: "mono" }, v)])), h("br"), acts, out];
  if (run && run.report?.checks) {
    children.push(h("h2", {}, "Verification result ", badge(run.disposition), ` exit ${run.exit_code}`),
      notice(`${run.host_kind} · profile ${run.profile} · genuine anchoring: ${run.genuine_anchoring ? "YES" : "NO"}. ${run.note}`,
        run.genuine_anchoring ? "info" : ""),
      h("table", { class: "checks", id: "checks" }, h("tbody", {}, ...run.report.checks.map((c) =>
        h("tr", {}, h("td", {}, simBadge(c.outcome, run.profile === "simulated-anchor" && (c.id.startsWith("commitment_") || c.id === "evidence_anchored"))),
          h("td", { class: "mono" }, c.id + (c.required ? "" : " (info)")), h("td", { class: "muted" }, c.detail))))),
      h("div", { class: "muted" }, run.report.scope));
  } else if (p.verification_runs.length) {
    children.push(h("h2", {}, "Previous runs"), h("table", {}, h("tbody", {}, ...p.verification_runs.map((r) =>
      h("tr", {}, h("td", {}, badge(r.disposition || r.state)), h("td", {}, r.host_kind), h("td", {}, `exit ${r.exit_code ?? "—"}`), h("td", {}, fmt(r.completed_at)))))));
  }
  box.replaceChildren(h("div", { class: "card", id: "package-detail" }, ...children));
}

// ------------------------------------------------------------------ DASH-12 Audit
async function auditView() {
  const r = await api("GET", "/api/v1/audit");
  const chain = r.chain.valid ? badge("VALID") : badge("INVALID");
  return h("div", {}, h("div", { class: "card" }, "Per-tenant hash-chained audit: ", chain, ` · ${r.chain.entries} entries` + (r.chain.valid ? ` · head ${short(r.chain.head, 16)}` : ` · first invalid seq ${r.chain.first_invalid_seq}`)),
    h("div", { class: "card" }, h("table", {}, h("thead", {}, h("tr", {}, ...["Seq", "Time", "Action", "Outcome", "Resource", "Correlation"].map((x) => h("th", {}, x)))),
      h("tbody", {}, ...r.items.map((a) => h("tr", {}, h("td", {}, a.seq), h("td", {}, fmt(a.occurred_at)), h("td", {}, a.action), h("td", {}, badge(a.outcome)),
        h("td", { class: "mono" }, `${a.resource_type || ""} ${short(a.resource_id, 8)}`), h("td", { class: "mono" }, short(a.correlation_id, 14))))))));
}

// ------------------------------------------------------------------ DASH-15 Users and Roles
async function users() {
  const r = await api("GET", "/api/v1/users");
  return h("div", {}, notice("Read-only view of the laboratory identity profile. Enrollment and revocation are CLI operations in this build.", "info"),
    h("div", { class: "card" }, h("table", {}, h("thead", {}, h("tr", {}, ...["Username", "Name", "Kind", "State", "Roles (canonical actors)"].map((x) => h("th", {}, x)))),
      h("tbody", {}, ...r.items.map((u) => h("tr", {}, h("td", {}, u.username), h("td", {}, u.display_name), h("td", {}, u.kind), h("td", {}, badge(u.state === "ACTIVE" ? "UP" : u.state)), h("td", { class: "mono" }, (u.roles || []).join(", "))))))));
}

// ------------------------------------------------------------------ DASH-16 System Health
async function health() {
  const r = await api("GET", "/api/v1/system/health");
  state.ready = r;
  const deps = Object.entries(r.dependencies).map(([k, v]) => h("tr", {}, h("td", {}, k), h("td", {}, badge(v.status)), h("td", { class: "muted mono" }, JSON.stringify(v))));
  const counts = r.counts.map((c) => h("tr", {}, h("td", {}, c.category), h("td", {}, badge(c.state)), h("td", {}, c.n)));
  return h("div", {}, h("div", { class: "card" }, h("h2", {}, "Dependencies (live readiness)"), h("table", {}, h("tbody", {}, ...deps))),
    h("div", { class: "card" }, h("h2", {}, "Queues and states (platform aggregates)"), h("table", {}, h("tbody", {}, ...counts)), h("div", { class: "muted" }, r.metrics_note)),
    h("div", { class: "card" }, h("h2", {}, "Audit chain"), badge(r.audit_chain.valid ? "VALID" : "INVALID"), ` ${r.audit_chain.entries} entries`));
}

const VIEWS = { "DASH-01": command, "DASH-02": vault, "DASH-03": provenance, "DASH-09": registry, "DASH-10": packagesView,
  "DASH-11": packagesView, "DASH-12": auditView, "DASH-15": users, "DASH-16": health };

render();
