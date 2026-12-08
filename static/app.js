// ── Verdict helpers ──────────────────────────────────────────────────────────
const VERDICT_LABELS = {
  red:   "Not Quantum-Safe",
  amber: "Partial",
  green: "PQ Key Exchange",
  blue:  "Review",
  grey:  "No PQC data",
};

function pillHtml(color, label) {
  const c = Object.prototype.hasOwnProperty.call(VERDICT_LABELS, color) ? color : "grey";
  return `<span class="pill ${c}">${esc(label ?? VERDICT_LABELS[c])}</span>`;
}

// ── Date formatting ──────────────────────────────────────────────────────────
function fmtDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d)) return String(iso);
  return d.toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric" });
}

// ── API fetch wrapper ─────────────────────────────────────────────────────────
async function apiFetch(path, opts) {
  const res = await fetch(path, opts);
  if (res.status === 401) {
    window.location.href = "/settings";
    return null;
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(body.detail || res.statusText);
  }
  return res.json();
}

// ── Status check — redirect to /settings if not configured ───────────────────
async function checkConfigured() {
  try {
    const s = await fetch("/api/status");
    const data = await s.json();
    if (!data.configured) window.location.href = "/settings";
  } catch {
    // ignore — backend may be starting
  }
}

// ── Escape HTML (text and attribute values) ──────────────────────────────────
function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
