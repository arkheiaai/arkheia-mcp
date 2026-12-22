import assert from "node:assert/strict";
import { exec } from "node:child_process";
import { afterEach, test } from "node:test";
import type { Report } from "../src/codex-checks.js";

// Exercise the same dist/ and scripts/ layout as the packaged client.
const { startCodexBridge }: typeof import("../src/codex-bridge.js") = require("../../dist/codex-bridge.js");
const original = globalThis.fetch;
afterEach(() => { globalThis.fetch = original; });

function invoke(command: string, input: object): Promise<{ systemMessage?: string }> {
    return new Promise((resolve, reject) => {
        const child = exec(command, { timeout: 5000 }, (err, output, diagnostics) => {
            if (err || diagnostics) return reject(err ?? Error("Unexpected hook diagnostic"));
            try { resolve(JSON.parse(output)); } catch (error) { reject(error); }
        });
        child.stdin!.end(JSON.stringify(input));
    });
}

test("separate hook processes share a private session and report the originating score once", async t => {
    const reports: Report[] = [];
    const active = new AbortController();
    const bridge = await startCodexBridge({ key: "local-test", clientVersion: "1.4.0", active: active.signal,
        record: (_, report) => reports.push(report) });
    t.after(() => bridge.close());
    const session = { session_id: "private-session", model: "gpt-6.2-sol" };
    const turn = { ...session, turn_id: "private-turn", transcript_path: "/not-a-source" };
    const call = { ...turn, tool_name: "apply_patch", tool_use_id: "private-id",
        tool_input: { command: "*** Begin Patch\n*** Add File: private.py\n+def private_name(): pass\n*** End Patch" } };
    const send = (hook_event_name: string, payload: object) =>
        invoke(bridge.hooks[hook_event_name][0].hooks[0].command, { ...payload, hook_event_name });
    let sent = 0;
    globalThis.fetch = async (_, options) => {
        sent++;
        const body = String(options?.body);
        assert.doesNotMatch(body, /private|not-a-source/);
        return Response.json({ request_id: JSON.parse(body).request_id, detection_id: "example", verdict: "LOW" });
    };
    await send("SessionStart", { ...session, source: "startup" });
    await send("UserPromptSubmit", { ...turn, prompt: "private instructions" });
    await send("PreToolUse", call);
    await send("PostToolUse", { ...call, tool_response: "Exit code: 0\nWall time: 0 seconds\nOutput:\nSuccess. Updated the following files:\nA private.py\n" });
    assert.equal(sent, 0);
    const result = await send("Stop", turn);
    assert.match(result.systemMessage!, /checked 1\/1/);
    assert.match(result.systemMessage!, /example/);
    assert.doesNotMatch(result.systemMessage!, /private/);
    assert.deepEqual(await send("Stop", turn), {});
    assert.equal(reports.length, 1);
    assert.equal(bridge.suspension, undefined);
    assert.equal(sent, 1);
    active.abort();
    assert.match((await send("Stop", turn)).systemMessage!, /could not assess/);
    assert.equal(sent, 1);
});

test("broken or unapproved sessions never score", async t => {
    const active = new AbortController();
    const options = { key: "local-test", clientVersion: "1.4.0", active: active.signal, record: () => assert.fail() };
    const bridge = await startCodexBridge(options);
    t.after(() => bridge.close());
    const command = bridge.hooks.SessionStart[0].hooks[0].command;
    assert.match((await invoke(command, { hook_event_name: "SessionStart", session_id: "s", source: "startup", model: "alias" })).systemMessage!, /could not assess/);
    assert.match((await invoke(command, {})).systemMessage!, /could not assess/);
    assert.equal(bridge.suspension, "identity");
    active.abort();
    await assert.rejects(startCodexBridge(options));
});
