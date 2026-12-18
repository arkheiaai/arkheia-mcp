import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as crypto from 'crypto';

/**
 * The alert ledger: one line per alert in ~/.arkheia/alerts.jsonl, so an alert seen by a sub-agent can be found
 * by the agent that handed it the work. A line holds only the detection id, the model name, the risk band and the
 * time. Never a prompt, a reply, a key or evidence. A write failure never fails a tool call.
 */

const ID_PATTERN = /^[A-Za-z0-9_.:-]{1,100}$/;
const MODEL_PATTERN = /^[A-Za-z0-9_.:/@+-]{1,100}$/;
export const KEEP_MS = 7 * 24 * 3600 * 1000;
export const SHOW_MS = 24 * 3600 * 1000;
export const THROTTLE_MS = 10 * 60 * 1000;

export const ledgerPath = () => path.join(os.homedir(), '.arkheia', 'alerts.jsonl');
export const shownPath = () => path.join(os.homedir(), '.arkheia', 'alerts-shown.json');

export type Alert = { detection_id: string; model: string; risk: string; at: string };

/** The risk band to record for an arkheia block, or undefined when it is not an alert. */
export function alertRisk(block: any): string | undefined {
    if (!block || typeof block !== "object") return undefined;
    const level = block.risk_level ?? block.risk;
    if (block.assessed === true && (level === "HIGH" || level === "MEDIUM")) return level;
    if (block.assessed !== true && (block.candidate_alert === "HIGH" || block.candidate_alert === "MEDIUM")) return block.candidate_alert;
    return undefined;
}

function parseLines(text: string): any[] {
    const out: any[] = [];
    for (const l of text.split("\n")) {
        if (!l.trim()) continue;
        try { const o = JSON.parse(l); if (o && typeof o === "object") out.push(o); } catch { /* skip a damaged line */ }
    }
    return out;
}

function note(msg: string) { try { process.stderr.write(`[arkheia] ${msg}\n`); } catch { /* nothing */ } }

function write(lines: object[], now: number): void {
    const p = ledgerPath();
    fs.mkdirSync(path.dirname(p), { recursive: true, mode: 0o700 });
    // Drop entries older than 7 days (rewrite only when something is stale).
    let existing = "";
    try { existing = fs.readFileSync(p, "utf8"); } catch { /* no ledger yet */ }
    const old = parseLines(existing);
    const fresh = old.filter((o) => Date.parse(o.at) >= now - KEEP_MS);
    if (fresh.length !== old.length) {
        const tmp = path.join(path.dirname(p), `.alerts.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`);
        fs.writeFileSync(tmp, fresh.map((o) => JSON.stringify(o)).join("\n") + (fresh.length ? "\n" : ""), { mode: 0o600 });
        fs.renameSync(tmp, p);
    }
    // One short append is atomic; the file is created 0600.
    fs.appendFileSync(p, lines.map((o) => JSON.stringify(o)).join("\n") + "\n", { mode: 0o600 });
}

/** Record an alert from a result's arkheia block. Returns true when a line was written. Never throws. */
export function recordAlert(block: any, model: unknown, now: number = Date.now()): boolean {
    try {
        const risk = alertRisk(block);
        const id = block?.detection_id;
        if (!risk || typeof id !== "string" || !ID_PATTERN.test(id)) return false;
        const m = typeof model === "string" && MODEL_PATTERN.test(model) ? model : "unknown";
        write([{ detection_id: id, model: m, risk, at: new Date(now).toISOString(), resolved: false }], now);
        return true;
    } catch { note("Could not write the alert ledger; the result is unaffected."); return false; }
}

/** Record that a report was accepted for this detection id. Never throws. */
export function recordResolution(detectionId: unknown, outcome: unknown, now: number = Date.now()): boolean {
    try {
        if (typeof detectionId !== "string" || !ID_PATTERN.test(detectionId)) return false;
        const o = outcome === "wrong" || outcome === "fine" ? outcome : "unknown";
        write([{ detection_id: detectionId, resolved: true, outcome: o, at: new Date(now).toISOString() }], now);
        return true;
    } catch { note("Could not write the alert ledger; the result is unaffected."); return false; }
}

/** Unresolved alerts from the last `withinMs`, oldest first. Never throws. */
export function unresolvedAlerts(now: number = Date.now(), withinMs: number = SHOW_MS): Alert[] {
    try {
        const rows = parseLines(fs.readFileSync(ledgerPath(), "utf8"));
        const resolved = new Set(rows.filter((r) => r.resolved === true).map((r) => r.detection_id));
        const seen = new Set<string>();
        const out: Alert[] = [];
        for (const r of rows) {
            if (r.resolved !== false || typeof r.detection_id !== "string" || resolved.has(r.detection_id) || seen.has(r.detection_id)) continue;
            const t = Date.parse(r.at);
            if (!Number.isFinite(t) || t < now - withinMs) continue;
            seen.add(r.detection_id);
            out.push({ detection_id: r.detection_id, model: String(r.model), risk: String(r.risk), at: r.at });
        }
        return out;
    } catch { return []; }
}

export function ageText(at: string, now: number = Date.now()): string {
    const mins = Math.max(0, Math.round((now - Date.parse(at)) / 60000));
    return mins < 60 ? `${mins} min` : `${Math.round(mins / 60)} h`;
}

/** The sentence added to a next_step when other alerts are still open. */
export function nagText(excludeId: string | undefined, now: number = Date.now()): string {
    const ids = unresolvedAlerts(now).map((a) => a.detection_id).filter((i) => i !== excludeId);
    if (!ids.length) return "";
    return ` ${ids.length} earlier alert${ids.length === 1 ? " is" : "s are"} still unresolved: ${ids.join(", ")}; check ${ids.length === 1 ? "it" : "them"} before building on that work.`;
}

export function listText(now: number = Date.now()): string[] {
    return unresolvedAlerts(now).map((a) => `${a.detection_id}  ${a.risk}  ${a.model}  ${ageText(a.at, now)} ago`);
}

/** Lines for the hook: each id at most once per 10 minutes (state in alerts-shown.json). Never throws. */
export function hookLines(now: number = Date.now()): string[] {
    try {
        const alerts = unresolvedAlerts(now);
        let shown: Record<string, number> = {};
        try { shown = JSON.parse(fs.readFileSync(shownPath(), "utf8")) || {}; } catch { /* first run */ }
        const lines: string[] = [];
        const next: Record<string, number> = {};
        for (const [id, t] of Object.entries(shown)) if (typeof t === "number" && t >= now - SHOW_MS) next[id] = t;
        for (const a of alerts) {
            if (typeof next[a.detection_id] === "number" && now - next[a.detection_id] < THROTTLE_MS) continue;
            lines.push(`Arkheia ${a.risk} alert ${a.detection_id} (${a.model}, ${ageText(a.at, now)} ago) is unresolved: check it, then call arkheia_report.`);
            next[a.detection_id] = now;
        }
        if (lines.length) {
            fs.mkdirSync(path.dirname(shownPath()), { recursive: true, mode: 0o700 });
            fs.writeFileSync(shownPath(), JSON.stringify(next), { mode: 0o600 });
        }
        return lines;
    } catch { return []; }
}
