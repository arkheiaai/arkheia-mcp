import * as fs from 'fs';
import * as path from 'path';
import * as readline from 'readline';
import { AGENT_PROTOCOL, BLOCK_BEGIN, BLOCK_END } from './guidance.js';

// `mcp-server setup-agent` is opt-in: it only ever edits one agent instructions file, between its own markers,
// after showing what it will add and getting a yes. Installing the package changes nothing.
const out = (s: string) => fs.writeSync(1, s + "\n");
const err = (s: string) => fs.writeSync(2, s + "\n");
const ALLOWED = ["CLAUDE.md", "AGENTS.md", "GEMINI.md"];

const USAGE = "Usage: mcp-server setup-agent [--file CLAUDE.md|AGENTS.md|GEMINI.md] [--print] [--yes]\n" +
    "Default file: ./CLAUDE.md if it exists, otherwise ./AGENTS.md. --print only shows the text. Without --yes you are asked first.";

export function block(): string { return `${BLOCK_BEGIN}\n${AGENT_PROTOCOL}${BLOCK_END}\n`; }

/** The file's new content: an existing marked block is replaced, otherwise the block is appended. Nothing else changes. */
export function applyBlock(existing: string): string {
    const b = block();
    const i = existing.indexOf(BLOCK_BEGIN);
    const j = existing.indexOf(BLOCK_END);
    if (i !== -1 && j > i) {
        const after = existing.slice(j + BLOCK_END.length).replace(/^\r?\n/, "");
        return existing.slice(0, i) + b + after;
    }
    if (existing.length === 0) return b;
    const sep = existing.endsWith("\n\n") ? "" : existing.endsWith("\n") ? "\n" : "\n\n";
    return existing + sep + b;
}

function defaultAsk(q: string): Promise<boolean> {
    return new Promise((resolve) => {
        const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
        let answered = false;
        rl.question(q, (a) => { answered = true; rl.close(); resolve(/^y(es)?$/i.test(a.trim())); });
        rl.on("close", () => { if (!answered) resolve(false); });
    });
}

export async function runSetupAgent(args: string[], opts: { cwd?: string; ask?: (q: string) => Promise<boolean> } = {}): Promise<number> {
    const cwd = opts.cwd ?? process.cwd();
    let file: string | undefined; let print = false; let yes = false;
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "--print") print = true;
        else if (a === "--yes" || a === "-y") yes = true;
        else if (a === "--file") { file = args[++i]; if (!file) { err("--file needs a value"); return 2; } }
        else if (a.startsWith("--file=")) file = a.slice(7);
        else { err(`Unknown option: ${a}`); err(USAGE); return 2; }
    }
    if (print) { out(block()); return 0; }
    const target = file ? path.resolve(cwd, file)
        : path.join(cwd, fs.existsSync(path.join(cwd, "CLAUDE.md")) ? "CLAUDE.md" : "AGENTS.md");
    if (!ALLOWED.includes(path.basename(target))) { err(`Only ${ALLOWED.join(", ")} can be edited. Nothing was changed.`); return 2; }
    const existing = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : "";
    const next = applyBlock(existing);
    if (next === existing) { out(`${target} already has the current Arkheia block. Nothing changed.`); return 0; }
    out(`This will ${existing.includes(BLOCK_BEGIN) ? "replace the Arkheia block in" : "add this block to"} ${target}:\n\n${block()}`);
    if (fs.existsSync(target)) out(`A backup of the current file is kept as ${target}.bak. Nothing else in the file is touched.`);
    const ok = yes || await (opts.ask ?? defaultAsk)("Go ahead? [y/N] ");
    if (!ok) { out("Nothing was changed."); return 1; }
    if (fs.existsSync(target)) fs.writeFileSync(target + ".bak", existing, { mode: 0o600 });
    const tmp = `${target}.arkheia-tmp`;
    fs.writeFileSync(tmp, next);
    fs.renameSync(tmp, target);
    out(`Updated ${target}.`);
    return 0;
}
