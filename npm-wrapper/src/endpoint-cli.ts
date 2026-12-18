import * as fs from 'fs';
import { SELFHOST_MODELS, loadEndpoints, probeEndpoint, removeEndpoint, saveEndpoint, validateEntry, type EndpointEntry } from './endpoints.js';

// `mcp-server endpoint ...` is a command-line mode that exits before any MCP server starts, so printing to
// the terminal cannot disturb the MCP protocol. It writes to the terminal with fs.writeSync.
const out = (s: string) => fs.writeSync(1, s + "\n");
const err = (s: string) => fs.writeSync(2, s + "\n");

const USAGE = [
    "Usage:",
    "  mcp-server endpoint set --model ID --base-url URL --server-model NAME [--key-env VAR]",
    "  mcp-server endpoint list",
    "  mcp-server endpoint remove --model ID",
    `Supported model: ${SELFHOST_MODELS.join(", ")}`,
    "--key-env is the NAME of the environment variable that holds your server key (leave it out for a local server).",
].join("\n");

function parseFlags(args: string[], allowed: string[]): { flags: Record<string, string>; error?: string } {
    const flags: Record<string, string> = {};
    for (let i = 0; i < args.length; i++) {
        let a = args[i];
        let val: string | undefined;
        const eq = a.indexOf("=");
        if (a.startsWith("--") && eq > 0) { val = a.slice(eq + 1); a = a.slice(0, eq); }
        const name = a.replace(/^--/, "");
        if (!a.startsWith("--") || !allowed.includes(name)) return { flags, error: `Unknown option: ${a.startsWith("--") ? a.split("=")[0] : "(unexpected argument)"}` };
        if (val === undefined) { val = args[++i]; if (val === undefined || val.startsWith("--")) return { flags, error: `--${name} needs a value` }; }
        flags[name] = val;
    }
    return { flags };
}

export async function runEndpointCli(args: string[]): Promise<number> {
    const [sub, ...rest] = args;
    if (sub === "list") {
        const p = parseFlags(rest, []);
        if (p.error) { err(p.error); return 2; }
        const eps = loadEndpoints((m) => err(m.trim()));
        const ids = Object.keys(eps);
        if (!ids.length) { out("No servers saved."); return 0; }
        for (const id of ids) {
            const e = eps[id];
            out(`${id}\n  address: ${e.base_url}\n  server model name: ${e.model}\n  key variable: ${e.key_env ?? "(none)"}\n  setup test: ${e.probe ?? "not run"}${e.probe_reason && e.probe !== "pass" ? ` (${e.probe_reason})` : ""}`);
        }
        return 0;
    }
    if (sub === "remove") {
        const p = parseFlags(rest, ["model"]);
        if (p.error || !p.flags.model) { err(p.error ?? "--model is needed"); err(USAGE); return 2; }
        const r = removeEndpoint(p.flags.model);
        if (!r.ok) { err(r.reason); return 1; }
        out(r.removed ? `Removed the saved server for ${p.flags.model}.` : `No server was saved for ${p.flags.model}.`);
        return 0;
    }
    if (sub === "set") {
        const p = parseFlags(rest, ["model", "base-url", "server-model", "key-env"]);
        const f = p.flags;
        if (p.error || !f.model || !f["base-url"] || !f["server-model"]) { err(p.error ?? "--model, --base-url and --server-model are all needed"); err(USAGE); return 2; }
        if (!SELFHOST_MODELS.includes(f.model)) {
            err(`Only DeepSeek V4.1 Flash (${SELFHOST_MODELS[0]}) can be checked on your own server for now. Nothing was saved.`);
            return 2;
        }
        const v = validateEntry({ base_url: f["base-url"], model: f["server-model"], key_env: f["key-env"] });
        if (!v.ok) { err(`Not saved: ${v.reason}.`); return 2; }
        const entry: EndpointEntry = v.entry;
        out("Testing your server with one small coding request...");
        const result = await probeEndpoint(entry);
        entry.probe = result.probe;
        entry.probe_reason = result.reason;
        let saved;
        try { saved = saveEndpoint(f.model, entry); } catch { saved = { ok: false as const, reason: "the config file could not be written" }; }
        if (!saved.ok) { err(`Not saved: ${saved.reason}.`); return 1; }
        if (result.probe === "pass") {
            out("Ready: replies from this server will be checked (labelled unconfirmed host).");
        } else {
            out(`Saved, but replies from this server cannot be checked yet: ${result.reason}.`);
            if (entry.key_env && !process.env[entry.key_env]) out(`Set ${entry.key_env} in this shell and run the same command again to re-test.`);
        }
        out("This is early development and accuracy is still improving.");
        return 0;
    }
    err(USAGE);
    return sub === undefined || sub === "help" || sub === "--help" ? 0 : 2;
}
