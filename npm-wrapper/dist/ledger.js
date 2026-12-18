"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.shownPath = exports.ledgerPath = exports.THROTTLE_MS = exports.SHOW_MS = exports.KEEP_MS = void 0;
exports.alertRisk = alertRisk;
exports.recordAlert = recordAlert;
exports.recordResolution = recordResolution;
exports.unresolvedAlerts = unresolvedAlerts;
exports.ageText = ageText;
exports.nagText = nagText;
exports.listText = listText;
exports.hookLines = hookLines;
const fs = __importStar(require("fs"));
const os = __importStar(require("os"));
const path = __importStar(require("path"));
const crypto = __importStar(require("crypto"));
/**
 * The alert ledger: one line per alert in ~/.arkheia/alerts.jsonl, so an alert seen by a sub-agent can be found
 * by the agent that handed it the work. A line holds only the detection id, the model name, the risk band and the
 * time. Never a prompt, a reply, a key or evidence. A write failure never fails a tool call.
 */
const ID_PATTERN = /^[A-Za-z0-9_.:-]{1,100}$/;
const MODEL_PATTERN = /^[A-Za-z0-9_.:/@+-]{1,100}$/;
exports.KEEP_MS = 7 * 24 * 3600 * 1000;
exports.SHOW_MS = 24 * 3600 * 1000;
exports.THROTTLE_MS = 10 * 60 * 1000;
const ledgerPath = () => path.join(os.homedir(), '.arkheia', 'alerts.jsonl');
exports.ledgerPath = ledgerPath;
const shownPath = () => path.join(os.homedir(), '.arkheia', 'alerts-shown.json');
exports.shownPath = shownPath;
/** The risk band to record for an arkheia block, or undefined when it is not an alert. */
function alertRisk(block) {
    if (!block || typeof block !== "object")
        return undefined;
    const level = block.risk_level ?? block.risk;
    if (block.assessed === true && (level === "HIGH" || level === "MEDIUM"))
        return level;
    if (block.assessed !== true && (block.candidate_alert === "HIGH" || block.candidate_alert === "MEDIUM"))
        return block.candidate_alert;
    return undefined;
}
function parseLines(text) {
    const out = [];
    for (const l of text.split("\n")) {
        if (!l.trim())
            continue;
        try {
            const o = JSON.parse(l);
            if (o && typeof o === "object")
                out.push(o);
        }
        catch { /* skip a damaged line */ }
    }
    return out;
}
function note(msg) { try {
    process.stderr.write(`[arkheia] ${msg}\n`);
}
catch { /* nothing */ } }
function write(lines, now) {
    const p = (0, exports.ledgerPath)();
    fs.mkdirSync(path.dirname(p), { recursive: true, mode: 0o700 });
    // Drop entries older than 7 days (rewrite only when something is stale).
    let existing = "";
    try {
        existing = fs.readFileSync(p, "utf8");
    }
    catch { /* no ledger yet */ }
    const old = parseLines(existing);
    const fresh = old.filter((o) => Date.parse(o.at) >= now - exports.KEEP_MS);
    if (fresh.length !== old.length) {
        const tmp = path.join(path.dirname(p), `.alerts.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`);
        fs.writeFileSync(tmp, fresh.map((o) => JSON.stringify(o)).join("\n") + (fresh.length ? "\n" : ""), { mode: 0o600 });
        fs.renameSync(tmp, p);
    }
    // One short append is atomic; the file is created 0600.
    fs.appendFileSync(p, lines.map((o) => JSON.stringify(o)).join("\n") + "\n", { mode: 0o600 });
}
/** Record an alert from a result's arkheia block. Returns true when a line was written. Never throws. */
function recordAlert(block, model, now = Date.now()) {
    try {
        const risk = alertRisk(block);
        const id = block?.detection_id;
        if (!risk || typeof id !== "string" || !ID_PATTERN.test(id))
            return false;
        const m = typeof model === "string" && MODEL_PATTERN.test(model) ? model : "unknown";
        write([{ detection_id: id, model: m, risk, at: new Date(now).toISOString(), resolved: false }], now);
        return true;
    }
    catch {
        note("Could not write the alert ledger; the result is unaffected.");
        return false;
    }
}
/** Record that a report was accepted for this detection id. Never throws. */
function recordResolution(detectionId, outcome, now = Date.now()) {
    try {
        if (typeof detectionId !== "string" || !ID_PATTERN.test(detectionId))
            return false;
        const o = outcome === "wrong" || outcome === "fine" ? outcome : "unknown";
        write([{ detection_id: detectionId, resolved: true, outcome: o, at: new Date(now).toISOString() }], now);
        return true;
    }
    catch {
        note("Could not write the alert ledger; the result is unaffected.");
        return false;
    }
}
/** Unresolved alerts from the last `withinMs`, oldest first. Never throws. */
function unresolvedAlerts(now = Date.now(), withinMs = exports.SHOW_MS) {
    try {
        const rows = parseLines(fs.readFileSync((0, exports.ledgerPath)(), "utf8"));
        const resolved = new Set(rows.filter((r) => r.resolved === true).map((r) => r.detection_id));
        const seen = new Set();
        const out = [];
        for (const r of rows) {
            if (r.resolved !== false || typeof r.detection_id !== "string" || resolved.has(r.detection_id) || seen.has(r.detection_id))
                continue;
            const t = Date.parse(r.at);
            if (!Number.isFinite(t) || t < now - withinMs)
                continue;
            seen.add(r.detection_id);
            out.push({ detection_id: r.detection_id, model: String(r.model), risk: String(r.risk), at: r.at });
        }
        return out;
    }
    catch {
        return [];
    }
}
function ageText(at, now = Date.now()) {
    const mins = Math.max(0, Math.round((now - Date.parse(at)) / 60000));
    return mins < 60 ? `${mins} min` : `${Math.round(mins / 60)} h`;
}
/** The sentence added to a next_step when other alerts are still open. */
function nagText(excludeId, now = Date.now()) {
    const ids = unresolvedAlerts(now).map((a) => a.detection_id).filter((i) => i !== excludeId);
    if (!ids.length)
        return "";
    return ` ${ids.length} earlier alert${ids.length === 1 ? " is" : "s are"} still unresolved: ${ids.join(", ")}; check ${ids.length === 1 ? "it" : "them"} before building on that work.`;
}
function listText(now = Date.now()) {
    return unresolvedAlerts(now).map((a) => `${a.detection_id}  ${a.risk}  ${a.model}  ${ageText(a.at, now)} ago`);
}
/** Lines for the hook: each id at most once per 10 minutes (state in alerts-shown.json). Never throws. */
function hookLines(now = Date.now()) {
    try {
        const alerts = unresolvedAlerts(now);
        let shown = {};
        try {
            shown = JSON.parse(fs.readFileSync((0, exports.shownPath)(), "utf8")) || {};
        }
        catch { /* first run */ }
        const lines = [];
        const next = {};
        for (const [id, t] of Object.entries(shown))
            if (typeof t === "number" && t >= now - exports.SHOW_MS)
                next[id] = t;
        for (const a of alerts) {
            if (typeof next[a.detection_id] === "number" && now - next[a.detection_id] < exports.THROTTLE_MS)
                continue;
            lines.push(`Arkheia ${a.risk} alert ${a.detection_id} (${a.model}, ${ageText(a.at, now)} ago) is unresolved: check it, then call arkheia_report.`);
            next[a.detection_id] = now;
        }
        if (lines.length) {
            fs.mkdirSync(path.dirname((0, exports.shownPath)()), { recursive: true, mode: 0o700 });
            fs.writeFileSync((0, exports.shownPath)(), JSON.stringify(next), { mode: 0o600 });
        }
        return lines;
    }
    catch {
        return [];
    }
}
