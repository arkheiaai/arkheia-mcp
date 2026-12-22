import { mkdtemp, rmdir } from "node:fs/promises";
import { createServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { approvedModel, CodexChecks, describe, type Report } from "./codex-checks.js";
import type { HookEvent, SessionStart } from "./codex-hooks.js";
import { hostedScorer } from "./codex-score.js";

type Start = SessionStart & { hook_event_name: "SessionStart" };
type Event = HookEvent | Start;
type Suspension = "overlap" | "transport" | "timeout" | "oversize" | "invalid-event" | "identity" | "key-rejected";

const eventNames = ["SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "SubagentStart",
    "SubagentStop", "PreCompact", "Interrupt", "Stop", "SessionEnd"];
const unavailable = "Arkheia could not assess this session. Check the model, hook delivery and local settings.";

function decode(data: string): Event {
    const event = JSON.parse(data);
    const name = event?.hook_event_name;
    const text = (field: string) => typeof event[field] === "string" && event[field].length > 0;
    if (!eventNames.includes(name) || !text("session_id")) throw Error();
    if (["SessionEnd", "Interrupt", "PreCompact"].includes(name)) return event;
    if (!text("model") || (name !== "SessionStart" && !text("turn_id"))) throw Error();
    if (name === "UserPromptSubmit" && typeof event.prompt !== "string") throw Error();
    if (name === "PreToolUse" || name === "PostToolUse") {
        if (!text("tool_name") || !text("tool_use_id") || typeof event.tool_input?.command !== "string"
            || (event.parent_tool_use_id !== undefined && !text("parent_tool_use_id"))) throw Error();
    }
    return event;
}

export type SessionOptions = {
    // The caller owns pin, effective hook inventory, trust and consent verification.
    // It must abort this session on disable, consent change or loss of readiness.
    key: string;
    clientVersion: string;
    active: AbortSignal;
    record: (turnId: string, report: Report) => void;
};

/** One private, transient listener per verified CLI startup. No background registration. */
export async function startCodexBridge(options: SessionOptions) {
    if (!options.key || options.active.aborted || !process.getuid) throw Error("Unavailable hook session");
    const directory = await mkdtemp(join(tmpdir(), "arkheia-"));
    const path = join(directory, "events.sock");
    const local = new AbortController();
    const signal = AbortSignal.any([options.active, local.signal]);
    const score = hostedScorer(options.key, options.clientVersion, signal);
    let session: CodexChecks | undefined;
    let sessionId: string | undefined;
    let busy = false;
    let suspension: Suspension | undefined;
    let deadline: AbortSignal | undefined;
    const sockets = new Set<Socket>();

    function suspend(reason: Suspension) {
        suspension ??= reason;
        session?.deliveryLost();
        local.abort();
    }

    async function receive(event: Event): Promise<string | undefined> {
        if (signal.aborted) return unavailable;
        if (event.hook_event_name === "SessionStart") {
            if (session || !approvedModel(event.model) || event.source !== "startup" || event.agent_id !== undefined) {
                suspend("identity");
                return unavailable;
            }
            sessionId = event.session_id;
            session = new CodexChecks(event, async counts => {
                const result = await score(counts, deadline);
                if (result.status === "unavailable" && result.reason === "key-rejected") suspend("key-rejected");
                return result;
            });
            return;
        }
        if (!session || event.session_id !== sessionId) {
            suspend("identity");
            return unavailable;
        }
        // Keep sequential admission, but reserve time for the hook reply. All
        // remaining eligible edits count as unavailable when this budget expires.
        if (event.hook_event_name === "Stop") deadline = AbortSignal.timeout(10000);
        const report = await session.accept(event);
        if (event.hook_event_name === "SessionEnd") {
            session = undefined;
            local.abort();
            return;
        }
        if (report && event.hook_event_name === "Stop") {
            if (options.active.aborted || (signal.aborted && !suspension)) return unavailable;
            options.record(event.turn_id, report);
            return describe(report);
        }
    }

    const server = createServer({ allowHalfOpen: true }, socket => {
        sockets.add(socket);
        socket.on("close", () => sockets.delete(socket));
        socket.on("error", () => suspend("transport"));
        socket.setTimeout(14000, () => { suspend("timeout"); socket.destroy(); });
        if (busy || signal.aborted) {
            if (!signal.aborted) suspend("overlap");
            socket.end(JSON.stringify({ systemMessage: unavailable }));
            return;
        }
        busy = true;
        const chunks: Buffer[] = [];
        let length = 0;
        socket.on("data", (chunk: Buffer) => {
            length += chunk.length;
            if (length > 8 * 1024 * 1024) suspend("oversize");
            else chunks.push(chunk);
        });
        socket.on("end", async () => {
            let systemMessage: string | undefined;
            try {
                systemMessage = await receive(decode(Buffer.concat(chunks).toString("utf8")));
            } catch {
                suspend("invalid-event");
                systemMessage = unavailable;
            } finally {
                busy = false;
                socket.end(JSON.stringify({ systemMessage }));
            }
        });
    });
    try {
        await new Promise<void>((ready, fail) => {
            server.once("error", fail);
            server.listen(path, () => { server.off("error", fail); ready(); });
        });
    } catch {
        await rmdir(directory).catch(() => {});
        throw Error("Could not open private hook session");
    }
    server.on("error", () => suspend("transport"));
    let closing: Promise<void> | undefined;
    function close(): Promise<void> {
        if (!closing) {
            local.abort();
            session = undefined;
            for (const socket of sockets) socket.destroy();
            closing = new Promise<void>(done => server.close(() => done())).then(() => rmdir(directory));
        }
        return closing;
    }
    const hook = resolve(__dirname, "../scripts/codex-hook.cjs");
    const quote = (s: string) => "'" + s.replaceAll("'", "'\\''") + "'";
    const command = [process.execPath, hook, path].map(quote).join(" ");
    const hooks = Object.fromEntries(eventNames.map(name =>
        [name, [{ hooks: [{ type: "command", command }] }]]));
    return { hooks, close, get suspension() { return suspension; } };
}
