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
exports.PROBE_PROMPT = exports.RUN_MAX_TOKENS = exports.PROBE_MAX_TOKENS = exports.MIN_LOGPROBS = exports.SELFHOST_MODELS = void 0;
exports.configPath = configPath;
exports.validateEntry = validateEntry;
exports.loadEndpoints = loadEndpoints;
exports.saveEndpoint = saveEndpoint;
exports.removeEndpoint = removeEndpoint;
exports.callEndpoint = callEndpoint;
exports.probeEndpoint = probeEndpoint;
const crypto = __importStar(require("crypto"));
const fs = __importStar(require("fs"));
const os = __importStar(require("os"));
const path = __importStar(require("path"));
const egress_js_1 = require("./egress.js");
const providers_js_1 = require("./providers.js");
/**
 * Your own server: an OpenAI-compatible address you name once, saved in ~/.arkheia/config.json under
 * `endpoints`, keyed by the Arkheia model id. Only the NAME of the environment variable that holds your key is
 * saved, never the key. The address must be https (or http on your own machine) and never an Arkheia address.
 */
/** DeepSeek V4.1 Flash is the only model supported on your own server for now. */
exports.SELFHOST_MODELS = ["deepseek-ai/DeepSeek-V4.1-Flash-1214"];
exports.MIN_LOGPROBS = 20;
exports.PROBE_MAX_TOKENS = 4096;
exports.RUN_MAX_TOKENS = 8192;
exports.PROBE_PROMPT = "Write a Python function add(a, b) that returns the sum of two numbers.";
const KEY_ENV_PATTERN = /^[A-Z_][A-Z0-9_]*$/;
const SERVER_MODEL_PATTERN = /^[A-Za-z0-9_.:/@+-]{1,200}$/;
function configPath() {
    return path.join(os.homedir(), '.arkheia', 'config.json');
}
/** Returns the cleaned entry, or a plain reason it is not usable. Never echoes a rejected value. */
function validateEntry(raw) {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw))
        return { ok: false, reason: "the entry is not an object" };
    const url = raw.base_url;
    if (typeof url !== "string" || !url.trim())
        return { ok: false, reason: "base_url is missing" };
    let u;
    try {
        u = new URL(url.trim());
    }
    catch {
        return { ok: false, reason: "base_url is not a valid address" };
    }
    if (u.username || u.password)
        return { ok: false, reason: "base_url must not contain a username or password" };
    if (u.search || u.hash)
        return { ok: false, reason: "base_url must not contain a query or fragment" };
    if (!(0, egress_js_1.isSecureHostedUrl)(u.href))
        return { ok: false, reason: "base_url must be https (http is allowed only on your own machine)" };
    if ((0, egress_js_1.isArkheiaHostedOrigin)(u.href, process.env.ARKHEIA_HOSTED_URL))
        return { ok: false, reason: "base_url must be your own server, not an Arkheia address" };
    const sm = raw.model;
    if (typeof sm !== "string" || !SERVER_MODEL_PATTERN.test(sm) || sm.includes("..") || sm.includes("//")) {
        return { ok: false, reason: "the server's model name is missing or not valid" };
    }
    const entry = { base_url: u.href.replace(/\/+$/, ""), model: sm };
    if (raw.key_env !== undefined && raw.key_env !== null && raw.key_env !== "") {
        if (typeof raw.key_env !== "string" || !KEY_ENV_PATTERN.test(raw.key_env)) {
            return { ok: false, reason: "key_env must be the NAME of an environment variable (capital letters, digits and underscores), not the key itself" };
        }
        entry.key_env = raw.key_env;
    }
    if (raw.probe === "pass" || raw.probe === "fail")
        entry.probe = raw.probe;
    if (typeof raw.probe_reason === "string")
        entry.probe_reason = raw.probe_reason.slice(0, 300);
    return { ok: true, entry };
}
function readConfigFile() {
    const p = configPath();
    if (!fs.existsSync(p))
        return { config: {} };
    try {
        const c = JSON.parse(fs.readFileSync(p, 'utf8'));
        if (c === null || typeof c !== "object" || Array.isArray(c))
            return { config: null, error: "the config file is not a JSON object" };
        return { config: c };
    }
    catch {
        return { config: null, error: "the config file could not be read" };
    }
}
/** The usable entries. An invalid one is ignored with a note on stderr (never a crash, never the rejected value). */
function loadEndpoints(note = (m) => process.stderr.write(m)) {
    const { config } = readConfigFile();
    const out = {};
    const raw = config?.endpoints;
    if (raw === undefined || raw === null)
        return out;
    if (typeof raw !== "object" || Array.isArray(raw)) {
        note("[arkheia] Ignoring endpoints in the config: not an object\n");
        return out;
    }
    for (const [id, value] of Object.entries(raw)) {
        const bad = (0, providers_js_1.modelNameError)(id, false);
        const v = bad ? { ok: false, reason: "the model id is not valid" } : validateEntry(value);
        if (v.ok)
            out[id] = v.entry;
        else
            note(`[arkheia] Ignoring your own-server entry for ${bad ? "a model id" : id}: ${v.reason}\n`);
    }
    return out;
}
function writeConfig(config) {
    const p = configPath();
    const dir = path.dirname(p);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = path.join(dir, `.config.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`);
    try {
        fs.writeFileSync(tmp, JSON.stringify(config, null, 2) + "\n", { mode: 0o600 });
        fs.chmodSync(tmp, 0o600);
        fs.renameSync(tmp, p);
    }
    catch (e) {
        try {
            fs.unlinkSync(tmp);
        }
        catch { /* nothing to clean */ }
        throw e;
    }
}
function saveEndpoint(id, entry) {
    const { config, error } = readConfigFile();
    if (!config)
        return { ok: false, reason: `${error}; nothing was changed` };
    const eps = config.endpoints && typeof config.endpoints === "object" && !Array.isArray(config.endpoints) ? config.endpoints : {};
    eps[id] = entry;
    config.endpoints = eps;
    writeConfig(config);
    return { ok: true };
}
function removeEndpoint(id) {
    const { config, error } = readConfigFile();
    if (!config)
        return { ok: false, reason: `${error}; nothing was changed` };
    const eps = config.endpoints;
    if (!eps || typeof eps !== "object" || !(id in eps))
        return { ok: true, removed: false };
    delete eps[id];
    writeConfig(config);
    return { ok: true, removed: true };
}
const isCount = (v) => typeof v === "number" && Number.isInteger(v) && v >= 0;
/**
 * One non-streaming chat request to the saved server, with token log-probabilities. The key (read from the named
 * environment variable) goes only to this address; redirects are refused; no reply body is ever echoed back.
 */
async function callEndpoint(entry, prompt, maxTokens, timeoutMs) {
    const headers = { "Content-Type": "application/json" };
    if (entry.key_env) {
        const key = process.env[entry.key_env];
        if (!key)
            return { ok: false, code: "key_variable_not_set", plain: `the environment variable ${entry.key_env} is not set` };
        headers["Authorization"] = `Bearer ${key}`;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let data;
    try {
        const resp = await fetch(`${entry.base_url}/chat/completions`, {
            method: "POST",
            headers,
            body: JSON.stringify({
                model: entry.model, messages: [{ role: "user", content: prompt }], max_tokens: maxTokens,
                logprobs: true, top_logprobs: 5, stream: false,
            }),
            redirect: "error", // the key is never re-sent to wherever a redirect points
            signal: controller.signal,
        });
        clearTimeout(timer);
        if (resp.status !== 200) {
            const why = resp.status === 401 || resp.status === 403 ? "the server did not accept the key"
                : resp.status === 404 ? "the server does not know this address or model name"
                    : `the server returned an error (HTTP ${resp.status})`;
            return { ok: false, code: `endpoint_http_${resp.status}`, plain: why };
        }
        data = await resp.json();
    }
    catch (e) {
        clearTimeout(timer);
        const d = (0, egress_js_1.describeTransportError)(e);
        const unreachable = d.code === "timeout" || d.code === "network_error" || d.code === "tls_error";
        return { ok: false, code: unreachable ? "endpoint_unreachable" : "endpoint_error", plain: `the server could not be reached (${d.text})` };
    }
    const choice = data?.choices?.[0];
    const content = choice?.message?.content;
    if (typeof content !== "string" || !content.trim()) {
        if (choice?.finish_reason === "length")
            return { ok: false, code: "ran_out_of_room", plain: "the test reply ran out of room; the server may cap output" };
        return { ok: false, code: "empty_reply", plain: "the server returned no reply text" };
    }
    const named = data?.model;
    if (typeof named === "string" && named.trim().toLowerCase() !== entry.model.toLowerCase()) {
        const shown = named.replace(/[^\x20-\x7e]/g, "").trim().slice(0, 100);
        return { ok: false, code: "wrong_model", plain: `This server reports model ${shown}; re-run endpoint set with --server-model ${shown}` };
    }
    const lp = choice?.logprobs?.content;
    if (!Array.isArray(lp) || lp.length < exports.MIN_LOGPROBS) {
        return { ok: false, code: "no_logprobs", plain: `the server does not return token log-probabilities (at least ${exports.MIN_LOGPROBS} are needed)`, content };
    }
    const reasoning = data?.usage?.completion_tokens_details?.reasoning_tokens;
    if (!isCount(reasoning))
        return { ok: false, code: "no_reasoning_count", plain: "the server does not report a thinking-token count", content };
    const completion = data?.usage?.completion_tokens;
    if (!isCount(completion))
        return { ok: false, code: "no_completion_count", plain: "the server does not report a completion-token count", content };
    return { ok: true, data, content, logprobs: lp, reasoning_tokens: reasoning, completion_tokens: completion };
}
/** One small coding request; passes only when the server can give everything a check needs. */
async function probeEndpoint(entry) {
    const r = await callEndpoint(entry, exports.PROBE_PROMPT, exports.PROBE_MAX_TOKENS, 120_000);
    if (r.ok)
        return { probe: "pass", reason: "ok" };
    return { probe: "fail", reason: r.plain };
}
