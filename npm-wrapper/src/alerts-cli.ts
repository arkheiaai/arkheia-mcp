import * as fs from 'fs';
import { hookLines, listText } from './ledger.js';

// `mcp-server alerts` prints the unresolved alerts from the last 24 hours. `alerts --hook` is the form a Claude Code
// PostToolUse hook runs: it prints nothing when there is nothing new, never fails, and each id shows at most once
// per 10 minutes. Its output is the JSON a hook uses to hand text to the agent.
export async function runAlertsCli(args: string[], out: (s: string) => void = (s) => { fs.writeSync(1, s); }): Promise<number> {
    if (args.includes("--hook")) {
        const lines = hookLines();
        if (lines.length) {
            out(JSON.stringify({ hookSpecificOutput: { hookEventName: "PostToolUse", additionalContext: lines.join("\n") } }) + "\n");
        }
        return 0;
    }
    if (args.length) { fs.writeSync(2, "Usage: mcp-server alerts [--hook]\n"); return 2; }
    const lines = listText();
    out((lines.length ? `Unresolved alerts from the last 24 hours (detection id, risk, model, age):\n${lines.join("\n")}` : "No unresolved alerts from the last 24 hours.") + "\n");
    return 0;
}
