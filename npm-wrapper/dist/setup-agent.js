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
exports.HOOK_COMMAND = void 0;
exports.block = block;
exports.applyBlock = applyBlock;
exports.runSetupAgent = runSetupAgent;
exports.applyHook = applyHook;
const fs = __importStar(require("fs"));
const os = __importStar(require("os"));
const path = __importStar(require("path"));
const readline = __importStar(require("readline"));
const guidance_js_1 = require("./guidance.js");
// `mcp-server setup-agent` is opt-in: it only ever edits one agent instructions file, between its own markers,
// after showing what it will add and getting a yes. Installing the package changes nothing.
const out = (s) => fs.writeSync(1, s + "\n");
const err = (s) => fs.writeSync(2, s + "\n");
const ALLOWED = ["CLAUDE.md", "AGENTS.md", "GEMINI.md"];
const USAGE = "Usage: mcp-server setup-agent [--file CLAUDE.md|AGENTS.md|GEMINI.md] [--print] [--yes]\n" +
    "       mcp-server setup-agent --hook [--user] [--yes]   (adds an alert-reminder hook to Claude Code settings)\n" +
    "Default file: ./CLAUDE.md if it exists, otherwise ./AGENTS.md. --print only shows the text. Without --yes you are asked first.";
function block() { return `${guidance_js_1.BLOCK_BEGIN}\n${guidance_js_1.AGENT_PROTOCOL}${guidance_js_1.BLOCK_END}\n`; }
/** The file's new content: an existing marked block is replaced, otherwise the block is appended. Nothing else changes. */
function applyBlock(existing) {
    const b = block();
    const i = existing.indexOf(guidance_js_1.BLOCK_BEGIN);
    const j = existing.indexOf(guidance_js_1.BLOCK_END);
    if (i !== -1 && j > i) {
        const after = existing.slice(j + guidance_js_1.BLOCK_END.length).replace(/^\r?\n/, "");
        return existing.slice(0, i) + b + after;
    }
    if (existing.length === 0)
        return b;
    const sep = existing.endsWith("\n\n") ? "" : existing.endsWith("\n") ? "\n" : "\n\n";
    return existing + sep + b;
}
function defaultAsk(q) {
    return new Promise((resolve) => {
        const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
        let answered = false;
        rl.question(q, (a) => { answered = true; rl.close(); resolve(/^y(es)?$/i.test(a.trim())); });
        rl.on("close", () => { if (!answered)
            resolve(false); });
    });
}
async function runSetupAgent(args, opts = {}) {
    const cwd = opts.cwd ?? process.cwd();
    let file;
    let print = false;
    let yes = false;
    let hook = false;
    let user = false;
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "--print")
            print = true;
        else if (a === "--yes" || a === "-y")
            yes = true;
        else if (a === "--hook")
            hook = true;
        else if (a === "--user")
            user = true;
        else if (a === "--file") {
            file = args[++i];
            if (!file) {
                err("--file needs a value");
                return 2;
            }
        }
        else if (a.startsWith("--file="))
            file = a.slice(7);
        else {
            err(`Unknown option: ${a}`);
            err(USAGE);
            return 2;
        }
    }
    if (hook)
        return installHook({ cwd, user, print, yes, ask: opts.ask ?? defaultAsk });
    if (user) {
        err("--user only goes with --hook");
        return 2;
    }
    if (print) {
        out(block());
        return 0;
    }
    const target = file ? path.resolve(cwd, file)
        : path.join(cwd, fs.existsSync(path.join(cwd, "CLAUDE.md")) ? "CLAUDE.md" : "AGENTS.md");
    if (!ALLOWED.includes(path.basename(target))) {
        err(`Only ${ALLOWED.join(", ")} can be edited. Nothing was changed.`);
        return 2;
    }
    const existing = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : "";
    const next = applyBlock(existing);
    if (next === existing) {
        out(`${target} already has the current Arkheia block. Nothing changed.`);
        return 0;
    }
    out(`This will ${existing.includes(guidance_js_1.BLOCK_BEGIN) ? "replace the Arkheia block in" : "add this block to"} ${target}:\n\n${block()}`);
    if (fs.existsSync(target))
        out(`A backup of the current file is kept as ${target}.bak. Nothing else in the file is touched.`);
    const ok = yes || await (opts.ask ?? defaultAsk)("Go ahead? [y/N] ");
    if (!ok) {
        out("Nothing was changed.");
        return 1;
    }
    if (fs.existsSync(target))
        fs.writeFileSync(target + ".bak", existing, { mode: 0o600 });
    const tmp = `${target}.arkheia-tmp`;
    fs.writeFileSync(tmp, next);
    fs.renameSync(tmp, target);
    out(`Updated ${target}.`);
    return 0;
}
// ── Optional Claude Code hook: remind the agent of unresolved alerts after each tool call ──────────────────────
exports.HOOK_COMMAND = "mcp-server alerts --hook";
const hookGroup = () => ({ matcher: "", hooks: [{ type: "command", command: exports.HOOK_COMMAND }] });
/** Adds our hook group to settings, leaving everything else (including other hooks) as it is. */
function applyHook(settings) {
    const s = settings && typeof settings === "object" && !Array.isArray(settings) ? settings : {};
    const hooks = s.hooks && typeof s.hooks === "object" && !Array.isArray(s.hooks) ? s.hooks : {};
    const post = Array.isArray(hooks.PostToolUse) ? hooks.PostToolUse : [];
    const has = post.some((g) => Array.isArray(g?.hooks) && g.hooks.some((h) => h?.command === exports.HOOK_COMMAND));
    if (has)
        return s;
    return { ...s, hooks: { ...hooks, PostToolUse: [...post, hookGroup()] } };
}
async function installHook(o) {
    const target = o.user ? path.join(os.homedir(), ".claude", "settings.json") : path.join(o.cwd, ".claude", "settings.json");
    const snippet = JSON.stringify({ hooks: { PostToolUse: [hookGroup()] } }, null, 2);
    if (o.print) {
        out(snippet);
        return 0;
    }
    let existing = "";
    let parsed = {};
    if (fs.existsSync(target)) {
        existing = fs.readFileSync(target, "utf8");
        try {
            parsed = existing.trim() ? JSON.parse(existing) : {};
        }
        catch {
            err(`${target} is not valid JSON, so it was not changed.`);
            return 1;
        }
    }
    const next = applyHook(parsed);
    if (next === parsed) {
        out(`${target} already has the Arkheia alert hook. Nothing changed.`);
        return 0;
    }
    out(`This will add this hook to ${target}, next to anything already there:\n\n${snippet}\n`);
    out("The command needs mcp-server on your PATH (npm install -g @arkheia/mcp-server). It prints nothing when there are no unresolved alerts.");
    if (fs.existsSync(target))
        out(`A backup of the current file is kept as ${target}.bak.`);
    const ok = o.yes || await o.ask("Go ahead? [y/N] ");
    if (!ok) {
        out("Nothing was changed.");
        return 1;
    }
    fs.mkdirSync(path.dirname(target), { recursive: true });
    if (fs.existsSync(target))
        fs.writeFileSync(target + ".bak", existing, { mode: 0o600 });
    const tmp = `${target}.arkheia-tmp`;
    fs.writeFileSync(tmp, JSON.stringify(next, null, 2) + "\n");
    fs.renameSync(tmp, target);
    out(`Updated ${target}.`);
    return 0;
}
