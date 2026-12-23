// TrustMesh dashboard. Plain ES module: no framework, no build step, no third-party code.
// All text reaches the page through textContent, so device names and messages cannot inject markup.

const $ = (id) => document.getElementById(id);
const state = { devices: new Map(), releases: [], audit: [], stats: null, roles: [], policy: {}, lab: null };
let selected = null; // id of the device in the drawer
let selectedLog = [];
let run = null; // scenario that is running or was run last

function h(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "on") for (const [event, handler] of Object.entries(value)) node.addEventListener(event, handler);
    else if (key === "class") node.className = value;
    else if (key === "width") node.style.width = value; // CSSOM: allowed by the CSP, unlike a style attribute
    else if (value === true) node.setAttribute(key, "");
    else if (value !== false && value != null) node.setAttribute(key, value);
  }
  node.append(...children.flat().filter((c) => c != null && c !== false));
  return node;
}

function s(tag, attributes = {}, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  node.append(...children);
  return node;
}

// Status is always icon + words. Each shape differs, so colour is never the only signal.
const SHAPES = {
  good: "M8 1l6 2.4v4.4c0 3.4-2.5 5.9-6 7.2-3.500-1.300-6-3.800-6-7.200V3.400zM5 8l2.200 2.200L11.200 6",
  warning: "M8 1.500L15 14H1zM8 6v4M8 12v.300",
  critical: "M5 1h6l4 4v6l-4 4H5l-4-4V5zM5.500 5.500l5 5M10.500 5.500l-5 5",
  neutral: "M8 1a7 7 0 100 14A7 7 0 008 1zM5 8h6",
};
function icon(tone) {
  const svg = s("svg", { viewBox: "0 0 16 16", class: `icon ${tone}`, "aria-hidden": "true" });
  svg.append(s("path", { d: SHAPES[tone], fill: "none", stroke: "currentColor", "stroke-width": "1.7", "stroke-linecap": "round", "stroke-linejoin": "round" }));
  return svg;
}

// Replace the children of a container but keep keyboard focus on the same control.
function fill(container, ...nodes) {
  const key = container.contains(document.activeElement) && document.activeElement.dataset.key;
  container.replaceChildren(...nodes.flat().filter(Boolean));
  if (key) container.querySelector(`[data-key="${CSS.escape(key)}"]`)?.focus({ preventScroll: true });
}

const STATES = {
  trusted: { label: "Trusted", tone: "good", text: "Full privileges of their role" },
  restricted: { label: "Restricted", tone: "warning", text: "May report, may not command" },
  quarantined: { label: "Quarantined", tone: "critical", text: "May only attest and update" },
  pending: { label: "Waiting for attestation", tone: "neutral" },
  revoked: { label: "Revoked", tone: "neutral" },
};
const TONES = { affirming: "good", warning: "warning", contraindicated: "critical", info: "neutral" };
const HOLDS = {
  "firmware.unknown": "Firmware does not match any signed release",
  "firmware.measurement_forged": "Firmware lied about its own hash",
  "firmware.svn_mismatch": "Certified version differs from the release",
  "evidence.replayed": "Sent old evidence again",
  "evidence.relayed": "Evidence came from another connection",
  "evidence.late": "Answered the challenge too late",
  "cose.signature": "Evidence was not signed by this device",
  "identity.clone_suspected": "A second device uses the same identity",
  "identity.state_rolled_back": "Device state was rolled back",
  "config.debug_enabled": "The debug port is open",
  "behaviour.untrusted": "Too many policy violations",
  operator: "Held by an operator",
};
const clock = (at) => new Date(at * 1000).toLocaleTimeString([], { hour12: false });
const role = (name) => name.replaceAll("-", " ");

// --- server ---------------------------------------------------------------------------------------

async function api(path, body) {
  const options = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  const response = await fetch(`/api/${path}`, options);
  const answer = await response.json();
  if (response.status === 401 && path !== "login") showLogin();
  if (!response.ok) throw new Error(answer.message);
  return answer;
}

async function act(path, body = {}, done = "") {
  try {
    const answer = await api(path, body);
    if (done) toast(done);
    return answer;
  } catch (error) {
    toast(error.message);
    return null;
  }
}

let toastTimer;
function toast(text) {
  $("toast").textContent = text;
  $("toast").classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $("toast").classList.remove("show"), 3500);
}

let stream;
function connect() {
  stream?.close();
  stream = new EventSource("/api/events");
  const on = (kind, handler) => stream.addEventListener(kind, (event) => { handler(JSON.parse(event.data)); schedule(); });
  const snapshot = (data) => {
    Object.assign(state, data, { devices: new Map(data.devices.map((d) => [d.id, d])) });
    $("login").hidden = true;
    $("app").hidden = false;
    $("logout").hidden = !data.login; // the lab has no login
    setLive(true);
    buildLab();
  };
  on("snapshot", snapshot);
  on("resync", snapshot);
  on("device", (d) => state.devices.set(d.id, d));
  on("removed", ({ id }) => { state.devices.delete(id); if (selected === id) $("drawer").close(); });
  on("reading", ({ id, topic, data, at }) => { const d = state.devices.get(id); if (d) d.readings[topic] = { data, at }; });
  on("releases", (releases) => { state.releases = releases; });
  on("stats", (stats) => { state.stats = stats; });
  on("audit", (entry) => {
    state.audit.unshift(entry);
    state.audit.length = Math.min(state.audit.length, 400);
    if (entry.device === selected) selectedLog.unshift(entry);
  });
  on("scenario", onScenario);
  stream.onerror = async () => {
    setLive(false);
    if (stream.readyState === EventSource.CLOSED) {
      const response = await fetch("/api/state").catch(() => null);
      if (response?.status === 401) showLogin();
      else setTimeout(connect, 2000);
    }
  };
}

function setLive(up) {
  $("live").textContent = up ? "Live" : "Connection lost, retrying";
  $("live").classList.toggle("down", !up);
}

function showLogin() {
  stream?.close();
  $("app").hidden = true;
  $("login").hidden = false;
  $("login-token").focus();
}

// --- rendering ------------------------------------------------------------------------------------

let scheduled = false;
function schedule() {
  if (scheduled) return;
  scheduled = true;
  requestAnimationFrame(() => { scheduled = false; render(); });
}

function render() {
  renderTiles();
  renderZones();
  renderDoor();
  if (!$("view-firmware").hidden) renderReleases();
  if (!$("view-audit").hidden) renderAudit();
  if (selected) renderDrawer();
}

function renderTiles() {
  const devices = [...state.devices.values()].filter((d) => d.state !== "revoked");
  const count = (prefix) => Object.entries(state.stats.counters).filter(([k]) => k.startsWith(prefix)).reduce((sum, [, v]) => sum + v, 0);
  const tile = (label, value, note = "") => h("div", {}, h("dt", {}, label), h("dd", {}, String(value), " ", h("small", {}, note)));
  const ms = state.stats.appraisal_ms;
  fill($("tiles"),
    tile("Devices online", devices.filter((d) => d.online).length, `of ${devices.length}`),
    tile("Attestations", count("attestation.").toLocaleString(), `${count("attestation.contraindicated")} failed`),
    tile("Connections refused", count("connection.rejected").toLocaleString()),
    tile("Requests denied", (count("telemetry.denied") + count("command.denied")).toLocaleString()),
    tile("Time to appraise", ms ? ms.p50 : "–", ms ? `ms median, ${ms.p95} ms p95` : ""));
}

const zones = {};
const chips = new Map();
function buildZones() {
  for (const name of ["trusted", "restricted", "quarantined"]) {
    const list = h("div", { class: "chips" });
    const count = h("span", { class: "count" }, "0");
    const empty = h("p", { class: "empty" }, name === "trusted" ? "No device has proved itself yet" : "None");
    zones[name] = { list, count, empty };
    $("door-panel").before(h("section", { class: `zone ${name}` },
      h("header", {}, icon(STATES[name].tone), h("h2", {}, STATES[name].label), count),
      h("p", { class: "hint" }, STATES[name].text), list, empty));
  }
}

function why(device) {
  if (device.hold) return HOLDS[device.hold] ?? device.hold;
  return device.attestation?.reasons[0]?.message ?? (device.state === "restricted" ? "Reputation is recovering" : "");
}

function renderZones() {
  const before = new Map([...chips].map(([id, chip]) => [id, chip.getBoundingClientRect()]));
  const counts = { trusted: 0, restricted: 0, quarantined: 0 };
  for (const [id, chip] of chips) if (!state.devices.has(id)) { chip.remove(); chips.delete(id); }
  for (const d of state.devices.values()) {
    if (!chips.has(d.id)) chips.set(d.id, h("button", { class: "chip", on: { click: () => openDrawer(d.id) } }));
    const chip = chips.get(d.id);
    const zone = d.state === "pending" ? "quarantined" : d.state;
    if (!zones[zone]) { chip.remove(); continue; } // revoked devices are listed in the drawer and the audit log
    counts[zone] += 1;
    chip.classList.toggle("offline", !d.online);
    chip.replaceChildren(
      h("div", { class: "row" }, h("span", { class: "name" }, d.name), h("span", { class: "score" }, d.online ? String(d.score.total) : "offline")),
      h("div", { class: "meter" }, h("i", { width: `${d.score.total}%` })),
      h("div", { class: "meta" }, h("span", {}, role(d.role)), h("span", {}, d.firmware ? `v${d.firmware.version} · ` : "", ["Simulated", "Software key", "Hardware key"][d.assurance])),
      d.state !== "trusted" ? h("div", { class: "why" }, why(d)) : "");
    if (chip.parentNode !== zones[zone].list) zones[zone].list.append(chip);
  }
  for (const [name, zone] of Object.entries(zones)) {
    zone.count.textContent = counts[name];
    zone.empty.hidden = counts[name] > 0;
  }
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  for (const [id, old] of before) { // let a chip travel to its new zone instead of jumping
    const now = chips.get(id)?.getBoundingClientRect();
    if (!now?.width || !old.width || (Math.abs(now.x - old.x) < 2 && Math.abs(now.y - old.y) < 2)) continue;
    chips.get(id).animate([{ transform: `translate(${old.x - now.x}px, ${old.y - now.y}px)` }, { transform: "none" }], { duration: 450, easing: "cubic-bezier(.2,.8,.2,1)" });
  }
}

const TEXT = {
  "enrollment.completed": (e) => `joined as ${role(e.detail.role)}`,
  "enrollment.renewed": () => "was enrolled again",
  "enrollment.token_issued": (e) => `Enrollment token issued for ${e.detail.name}`,
  "enrollment.unregistered": (e) => `Genuine ${e.detail.model} that nobody enrolled`,
  "enrollment.bad_token": () => "Enrollment token was unknown, expired or already used",
  "state.trusted": (e) => `is trusted with score ${e.detail.score}`,
  "state.restricted": (e) => `is restricted with score ${e.detail.score}`,
  "state.quarantined": (e) => `was quarantined with score ${e.detail.score}`,
  "command.allowed": (e) => `may use ${e.detail.action} on ${e.detail.target}`,
  "command.denied": (e) => `may not use ${e.detail.action} on ${e.detail.target}. ${e.detail.message}`,
  "identity.revoked": () => "tried to come back after revocation",
  "identity.session_replaced": (e) => `connected again from ${e.detail.new}`,
  "firmware.offered": (e) => `was offered firmware ${e.detail.version}`,
  "release.published": (e) => `Release ${e.detail.model} ${e.detail.version} published`,
  "release.withdrawn": (e) => `Release ${e.detail.model} ${e.detail.version} withdrawn`,
  "release.minimum_raised": (e) => `${e.detail.model} now needs security version ${e.detail.svn}`,
  "operator.login": () => "Operator logged in",
  "operator.login_failed": () => "Operator login failed",
  "operator.revoked": () => "was revoked by the operator",
  "operator.quarantined": () => "was quarantined by the operator",
  "operator.released": () => "was released by the operator and must attest again",
  "operator.removed": (e) => `${e.detail.removed} was removed`,
};
function entryRow(e, showName = true) {
  const text = TEXT[e.kind]?.(e) ?? e.detail.message ?? e.kind;
  const more = e.detail.suppressed ? ` (and ${e.detail.suppressed} more)` : "";
  return h("li", {}, h("time", {}, clock(e.at)), icon(TONES[e.severity] ?? e.severity),
    h("div", {}, showName && e.name ? h("b", {}, e.name, " ") : "", text, more, " ", h("span", { class: "kind" }, e.kind)));
}

const STRANGER = /^(tls\.|connection\.|enrollment\.(unregistered|bad_token)|decode\.|identity\.(chain|malformed|expired|model))/;
function renderDoor() {
  const rows = state.audit.filter((e) => STRANGER.test(e.kind)).slice(0, 6);
  fill($("door"), rows.length ? rows.map((e) => entryRow(e)) : h("li", { class: "none" }, "Nobody unknown has tried to connect yet."));
}

function renderAudit() {
  const words = $("audit-search").value.toLowerCase(), severity = $("audit-severity").value;
  const rows = state.audit.filter((e) => (!severity || e.severity === severity) && (!words || JSON.stringify(e).toLowerCase().includes(words)));
  fill($("audit"), rows.length ? rows.map((e) => entryRow(e)) : h("li", { class: "none" }, "No entries match."));
}

function renderReleases() {
  const status = { active: ["good", "Current"], withdrawn: ["warning", "Withdrawn"], blocked: ["critical", "Blocked: too old"] };
  fill($("releases"), state.releases.map((r) => {
    const users = [...state.devices.values()].filter((d) => d.firmware?.fwid === r.fwid && d.state !== "revoked").length;
    const [tone, label] = status[r.status];
    return h("tr", {}, h("td", {}, r.model), h("td", {}, r.version), h("td", {}, `${r.svn} (minimum ${r.minimum_svn})`),
      h("td", {}, h("span", { class: "state" }, icon(tone), label)), h("td", {}, String(users)),
      h("td", { class: "mono", title: r.fwid }, r.fwid.slice(0, 16), "…"), h("td", {}, r.notes),
      h("td", {}, r.status === "active" && h("button", { class: "danger", "data-key": r.fwid, on: { click: () => withdraw(r, users) } }, "Withdraw")));
  }));
}

function withdraw(r, users) {
  confirmBox(`Withdraw ${r.model} ${r.version}?`,
    `${users} device${users === 1 ? "" : "s"} running it will be restricted immediately and offered a newer release, if there is one.`,
    "Withdraw", () => act(`releases/${r.fwid}/withdraw`, {}, "Release withdrawn"));
}

// --- device drawer --------------------------------------------------------------------------------

async function openDrawer(id) {
  selected = id;
  selectedLog = [];
  renderDrawer();
  $("drawer").showModal();
  $("drawer").scrollTop = 0;
  const entries = await api(`devices/${id}/audit`).catch(() => []);
  if (selected === id) { selectedLog = entries; renderDrawer(); }
}

const CLAIMS = {
  "instance-identity": ["Identity", "Recognised, with an unbroken attestation history"],
  configuration: ["Boot configuration", "Secure boot on, debug port closed"],
  executables: ["Firmware", "Matches a signed release"],
  hardware: ["Hardware", "Genuine, with fused secrets"],
  "storage-opaque": ["Storage", "Encrypted with a hardware key"],
};
const ASSURANCE = [
  "Simulated. The secret key is a file on a computer, so this proves the protocol, not the hardware.",
  "Real microcontroller, but its secret is in ordinary flash and can be read with physical access.",
  "The secret is fused into the chip and software cannot read it.",
];
const PARTS = { identity: "Identity", firmware: "Firmware", configuration: "Boot configuration", currency: "Newest release", hardware: "Hardware root" };

function renderDrawer() {
  const d = state.devices.get(selected);
  if (!d) return;
  const info = STATES[d.state], a = d.attestation, sc = d.score;
  const reasons = a?.reasons ?? [];
  const call = (action, done) => () => act(`devices/${d.id}/${action}`, {}, done);
  const button = (label, key, click, options = {}) => h("button", { "data-key": key, class: options.class ?? "", disabled: options.disabled ?? false, on: { click } }, label);

  fill($("drawer-body"),
    h("header", {},
      h("div", {}, h("h2", { id: "drawer-title" }, d.name),
        h("span", { class: "badge" }, icon(info.tone), info.label, d.online ? "" : " · offline")),
      button("Close", "close", () => $("drawer").close())),
    ...(reasons.length ? reasons : d.hold ? [{ tier: "contraindicated", message: HOLDS[d.hold] ?? d.hold }] : [])
      .map((r) => h("p", { class: `finding ${TONES[r.tier]}` }, r.message)),
    h("div", { class: "actions" },
      button("Attest now", "reattest", call("reattest", "Challenge sent"), { disabled: !d.online }),
      button("Update firmware", "update", call("update", "Update offered"), { disabled: !d.online || d.latest }),
      d.hold && d.state !== "revoked"
        ? /clone|rolled_back/.test(d.hold)
          ? button("Enroll again", "reenroll", () => reenroll(d))
          : button("Release", "release", call("release", "Released. It must attest again"))
        : button("Quarantine", "quarantine", call("quarantine", "Quarantined"), { disabled: d.state === "revoked" }),
      d.state !== "revoked" && button("Remove", "remove", () => confirmBox(`Remove ${d.name}?`, "The device loses access. It can join again with a new enrollment token.", "Remove", call("remove", "Device removed"))),
      button("Revoke", "revoke", () => confirmBox(`Revoke ${d.name}?`, "Its connection is cut now and this device can never join again. This cannot be undone.", "Revoke", call("revoke", "Device revoked")), { class: "danger", disabled: d.state === "revoked" })),

    h("section", {}, h("h3", {}, "Trust score"),
      h("div", { class: "equation" }, h("span", { class: "hero" }, String(sc.total)),
        h("span", { class: "terms" }, "= posture ", h("b", {}, String(sc.posture)), " × reputation ", h("b", {}, sc.reputation.toFixed(2)), " × freshness ", h("b", {}, sc.freshness.toFixed(2)),
          sc.capped ? h("div", {}, "Capped at 20 because a check failed. Good results elsewhere do not compensate.") : "")),
      h("div", { class: "parts" }, Object.entries(PARTS).flatMap(([key, label]) => [
        h("span", {}, label), h("div", { class: "meter" }, h("i", { width: `${(100 * sc.parts[key]) / sc.max[key]}%` })), h("span", { class: "num" }, `${sc.parts[key]} of ${sc.max[key]}`)]))),
    d.history.length > 1 && h("section", {}, h("h3", {}, "Score over time"), historyChart(d.history)),

    a && h("section", {}, h("h3", {}, "Last attestation"),
      h("dl", { class: "facts" },
        Object.entries(CLAIMS).flatMap(([key, [label, good]]) => {
          const claim = a.vector[key];
          const text = !claim ? "No statement. This device cannot prove it" : claim.tier === "affirming" ? good : `${claim.tier === "warning" ? "Warning" : "Failed"} (code ${claim.value})`;
          return [h("dt", {}, label), h("dd", { class: "state" }, icon(claim ? TONES[claim.tier] : "neutral"), h("span", {}, text))];
        }),
        h("dt", {}, "Checked at"), h("dd", {}, `${clock(a.issued_at)}, valid until ${clock(a.expires_at)}`))),

    h("section", {}, h("h3", {}, "Identity and firmware"),
      h("dl", { class: "facts" },
        h("dt", {}, "Assurance"), h("dd", {}, h("b", {}, d.assurance_label), h("br"), ASSURANCE[d.assurance]),
        h("dt", {}, "Model and role"), h("dd", {}, `${d.model}, ${role(d.role)}`),
        d.firmware && [h("dt", {}, "Firmware"), h("dd", {}, `${d.firmware.version}, security version ${d.firmware.svn}${d.latest ? " (newest)" : ""}`),
          h("dt", {}, "Measured hash"), h("dd", { class: "mono" }, d.firmware.fwid)].flat(),
        h("dt", {}, "Device ID"), h("dd", { class: "mono" }, d.id),
        h("dt", {}, "Device key"), h("dd", { class: "mono" }, d.device_key),
        Object.entries(d.readings).flatMap(([topic, r]) => [h("dt", {}, topic), h("dd", {}, Object.entries(r.data).map(([k, v]) => `${k} ${v}`).join(", "), ` at ${clock(r.at)}`)]))),
    h("section", {}, h("h3", {}, "History"), h("ol", { class: "log" }, selectedLog.slice(0, 15).map((e) => entryRow(e, false)))));
}

function historyChart(points) {
  const W = 470, H = 110, left = 26, bottom = 92;
  const [t0, t1] = [points[0][0], points.at(-1)[0]];
  const x = (t) => left + ((W - left - 6) * (t - t0)) / Math.max(1, t1 - t0), y = (v) => bottom - (bottom - 6) * (v / 100);
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img", "aria-label": `Trust score from ${points[0][1]} to ${points.at(-1)[1]}` });
  svg.append(s("line", { class: "grid", x1: left, x2: W, y1: bottom, y2: bottom }));
  for (const v of [state.policy.restricted_at, state.policy.trusted_at]) {
    svg.append(s("line", { class: "limit", x1: left, x2: W, y1: y(v), y2: y(v) }), s("text", { x: 0, y: y(v) + 4 }, String(v)));
  }
  let path = `M${x(t0)} ${y(points[0][1])}`;
  for (const [t, v] of points.slice(1)) path += `H${x(t).toFixed(1)}V${y(v).toFixed(1)}`; // steps: a verdict holds until the next one
  const cursor = s("line", { class: "cursor", y1: 6, y2: bottom, visibility: "hidden" });
  svg.append(s("path", { class: "line", d: path }), s("circle", { class: "dot", r: 4, cx: x(t1), cy: y(points.at(-1)[1]) }), cursor,
    s("text", { x: left, y: H - 2 }, clock(t0)), s("text", { x: W, y: H - 2, "text-anchor": "end" }, clock(t1)));
  const tip = h("div", { class: "tip", hidden: true });
  const chart = h("div", { class: "chart" }, svg, tip);
  chart.addEventListener("pointermove", (event) => {
    const box = svg.getBoundingClientRect(), at = ((event.clientX - box.left) / box.width) * W;
    const [t, v] = points.reduce((best, p) => (Math.abs(x(p[0]) - at) < Math.abs(x(best[0]) - at) ? p : best));
    cursor.setAttribute("x1", x(t)); cursor.setAttribute("x2", x(t)); cursor.setAttribute("visibility", "visible");
    tip.hidden = false; tip.textContent = `${v} at ${clock(t)}`; tip.style.left = `${(x(t) / W) * 100}%`;
  });
  chart.addEventListener("pointerleave", () => { tip.hidden = true; cursor.setAttribute("visibility", "hidden"); });
  return chart;
}

// --- dialogs --------------------------------------------------------------------------------------

function modal(...content) {
  $("modal-body").replaceChildren(...content);
  if (!$("modal").open) $("modal").showModal();
}
const closeModal = () => $("modal").close();

function confirmBox(title, text, verb, action) {
  modal(h("h2", {}, title), h("p", { class: "hint" }, text),
    h("div", { class: "actions" }, h("button", { on: { click: closeModal } }, "Cancel"),
      h("button", { class: "danger", on: { click: () => { closeModal(); action(); } } }, verb)));
}

function showToken(name, token) {
  modal(h("h2", {}, `Token for ${name}`),
    h("p", { class: "hint" }, "Give this to the device. It works once, for one device, and is not shown again."),
    h("p", { class: "token mono" }, token),
    h("div", { class: "actions" }, h("button", { on: { click: () => navigator.clipboard.writeText(token).then(() => toast("Copied")) } }, "Copy"),
      h("button", { class: "primary", on: { click: closeModal } }, "Done")));
}

async function reenroll(d) {
  const answer = await act(`devices/${d.id}/reenroll`);
  if (answer) showToken(d.name, answer.result);
}

function enrollForm() {
  const name = h("input", { id: "enroll-name", required: true, pattern: "[a-z0-9][a-z0-9\\-]{1,30}", placeholder: "hallway-temp" });
  const kind = h("select", { id: "enroll-role" }, state.roles.map((r) => h("option", { value: r }, role(r))));
  const error = h("p", { class: "form-error", role: "alert" });
  modal(h("form", { on: { submit: async (event) => {
    event.preventDefault();
    try { showToken(name.value, (await api("enrollments", { name: name.value, role: kind.value })).token); } catch (e) { error.textContent = e.message; }
  } } },
  h("h2", {}, "Enroll a device"),
  h("label", { for: "enroll-name" }, "Name"), name, h("p", { class: "hint" }, "Lowercase letters, digits and hyphens"),
  h("label", { for: "enroll-role" }, "Role"), kind, h("p", { class: "hint" }, "The role decides what the device may do."), error,
  h("div", { class: "actions" }, h("button", { type: "button", on: { click: closeModal } }, "Cancel"), h("button", { class: "primary" }, "Create token"))));
}

// --- attack lab -----------------------------------------------------------------------------------

const GROUPS = { legitimate: "Legitimate", unauthorized: "Unauthorized devices", tampered: "Tampered devices", misuse: "Misuse of trust" };
const rows = new Map();
function buildLab() {
  $("lab").hidden = !state.lab;
  if (!state.lab) return;
  rows.clear();
  const list = Object.entries(GROUPS).flatMap(([group, title]) => [h("h3", {}, title),
    ...state.lab.scenarios.filter((x) => x.group === group).map((x) => {
      const verdict = h("span", { class: "verdict" });
      const button = h("button", { class: "attack", title: x.defence, on: { click: () => act("lab/run", { scenario: x.id }) } }, h("span", {}, x.title), verdict);
      rows.set(x.id, { button, verdict });
      return button;
    })]);
  $("lab-list").replaceChildren(...list);
  renderLab();
}

function renderLab() {
  for (const [id, { button, verdict }] of rows) {
    button.disabled = state.lab.running;
    const passed = state.lab.results[id];
    verdict.replaceChildren(...(state.lab.running && run?.id === id ? ["Running"] : passed === undefined ? ["Run"] : [icon(passed ? "good" : "critical"), id === "legitimate" ? (passed ? "Accepted" : "Failed") : passed ? "Stopped" : "Not stopped"]));
  }
}

function onScenario(event) {
  const info = state.lab.scenarios.find((x) => x.id === event.id);
  if (event.type === "start") {
    run = { id: event.id, list: h("ol") };
    state.lab.running = true;
    $("lab-run").hidden = false;
    $("lab-run").replaceChildren(h("h2", {}, info.title), h("dl", {}, h("dt", {}, "Attacker has"), h("dd", {}, info.attacker), h("dt", {}, "Defence"), h("dd", {}, info.defence)), run.list);
    $("lab").scrollTop = 0;
  } else if (event.type === "step") {
    run?.list.append(h("li", {}, h("span", { class: "actor" }, event.actor[0].toUpperCase() + event.actor.slice(1)), h("span", {}, event.text)));
  } else if (event.type === "check") {
    run?.list.append(h("li", { class: "check" }, h("span"), icon(event.passed ? "good" : "critical"), h("span", {}, event.text, h("small", {}, event.observed))));
  } else {
    state.lab.running = false;
    state.lab.results[event.id] = event.passed;
    const time = event.detection_ms ? ` in ${event.detection_ms} ms` : "";
    const text = event.id === "legitimate" ? (event.passed ? "Accepted and working" : "Something went wrong") : event.passed ? `Stopped${time}` : "The defence did not hold";
    run?.list.after(h("p", { class: "outcome" }, icon(event.passed ? "good" : "critical"), text));
  }
  renderLab();
}

// --- start ----------------------------------------------------------------------------------------

for (const button of document.querySelectorAll("[data-view]")) {
  button.addEventListener("click", () => {
    for (const other of document.querySelectorAll("[data-view]")) {
      other.toggleAttribute("aria-current", other === button);
      if (other === button) other.setAttribute("aria-current", "page");
      $(`view-${other.dataset.view}`).hidden = other !== button;
    }
    render();
  });
}
$("audit-search").addEventListener("input", renderAudit);
$("audit-severity").addEventListener("input", renderAudit);
$("enroll").addEventListener("click", enrollForm);
$("logout").addEventListener("click", async () => { await act("logout"); showLogin(); });
$("drawer").addEventListener("close", () => { selected = null; });
$("drawer").addEventListener("click", (event) => { if (event.target === $("drawer")) $("drawer").close(); });
$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("login-error").textContent = "";
  try { await api("login", { token: $("login-token").value }); $("login-token").value = ""; connect(); } catch (error) { $("login-error").textContent = error.message; }
});

buildZones();
const hash = new URLSearchParams(location.hash.slice(1)).get("token");
if (hash) {
  history.replaceState(null, "", "/"); // take the token out of the address bar and the history
  await api("login", { token: hash }).catch(() => {});
}
const probe = await fetch("/api/state").catch(() => null);
if (probe?.ok) connect();
else showLogin();
