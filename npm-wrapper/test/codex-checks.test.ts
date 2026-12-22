import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { astraModel, CodexChecks, describe, type Scorer } from "../src/codex-checks.js";
import { PatchHistory, type Counts } from "../src/codex-measure.js";
import { standardModules } from "../src/codex-stdlib.js";

const start = { session_id: "session", model: astraModel, source: "startup" };
const turn = (turn_id: string) => ({ ...start, turn_id });
const prompt = (id: string) => ({ ...turn(id), hook_event_name: "UserPromptSubmit" as const, prompt: "edit" });
const stop = (id: string) => ({ ...turn(id), hook_event_name: "Stop" as const });
function edit(id: string, tool_use_id: string, code: string) {
    return { ...turn(id), tool_name: "apply_patch", tool_use_id, hook_event_name: "PreToolUse" as const,
        tool_input: { command: `*** Begin Patch\n*** Add File: m.py\n+${code}\n*** End Patch` } };
}
function post(before: ReturnType<typeof edit>) {
    return { ...before, hook_event_name: "PostToolUse" as const,
        tool_response: "Exit code: 0\nWall time: 0 seconds\nOutput:\nSuccess. Updated the following files:\nA m.py\n" };
}
async function complete(checks: CodexChecks, before: ReturnType<typeof edit>) {
    await checks.accept(before);
    await checks.accept(post(before));
}
const clear: Scorer = async () => ({ status: "clear", detectionId: "abc" });

test("lost success withholds a later dependent edit, without crediting the proposal or losing independent checks", async () => {
    const sent: Counts[] = [];
    const checks = new CodexChecks(start, async counts => { sent.push(counts); return clear(counts); });
    await checks.accept(prompt("1"));
    const missing = edit("1", "lost", "def earlier(): pass");
    await checks.accept(missing);
    await checks.accept(missing);
    const first = await checks.accept(stop("1"));
    assert.equal(first?.coverage.attempts, 1);
    assert.equal(first?.coverage.unpaired, 1);
    await checks.accept(prompt("2"));
    const shell = { ...edit("2", "read", ""), tool_name: "Bash", tool_input: { command: "read" } };
    await checks.accept(shell);
    await checks.accept({ ...post(shell), tool_response: "from elsewhere import earlier\nearlier()" });
    await complete(checks, edit("2", "dependent", "def earlier(): pass"));
    await complete(checks, edit("2", "independent", "def other(): pass"));
    const second = (await checks.accept(stop("2")))!;
    assert.deepEqual(second.results.map(r => r.status), ["uncertain-history", "clear"]);
    assert.equal(second.coverage.unavailable, 1);
    assert.match(describe(second), /checked 1\/2.*\nIncomplete/);
    assert.deepEqual(sent, [{ defs_written: 1, defs_unseen: 1, unseen_imported_and_called: 0 }]);
    assert.equal(await checks.accept(stop("2")), undefined);
});

test("all attempts remain in coverage, including known failure, missing post and unavailable score", async () => {
    let called = 0;
    const checks = new CodexChecks(start, async () => {
        if (called++) throw new Error("private");
        return { status: "alert", detectionId: "first" };
    });
    await checks.accept(prompt("1"));
    const failed = edit("1", "failure", "def live(): pass");
    await checks.accept(failed);
    checks.recordToolFailure({ ...failed, outcome: "failed" });
    await checks.accept(edit("1", "lost", "def lost(): pass"));
    await complete(checks, edit("1", "empty", "x = 1"));
    await complete(checks, edit("1", "live", "def live(): pass"));
    await complete(checks, edit("1", "offline", "def other(): pass"));
    const report = (await checks.accept(stop("1")))!;
    assert.deepEqual(report.coverage, { attempts: 5, checked: 1, failed: 1, unpaired: 1, noDefinition: 1, unavailable: 1, excluded: 0 });
    assert.match(describe(report), /checked 1\/5[\s\S]*Incomplete[\s\S]*Alert first/);
    assert.doesNotMatch(describe(report), /private/);
});

test("bad attribution invalidates every pending candidate before scoring", async () => {
    let calls = 0;
    const checks = new CodexChecks(start, counts => { calls++; return clear(counts); });
    await checks.accept(prompt("1"));
    await complete(checks, edit("1", "ok", "def yes(): pass"));
    await checks.accept({ ...turn("1"), hook_event_name: "SubagentStart" });
    assert.equal((await checks.accept(stop("1")))?.coverage.unavailable, 1);
    assert.equal(calls, 0);
});

const output = (text: string) => ({ kind: "output" as const, text });
const write = (addedPython: string[], shown: string[] = []) => ({
    kind: "write" as const, toolUseId: "a", patch: { addedPython, shown },
});
const counts = (written: number, unseen: number, called: number) => ({ toolUseId: "a", status: "eligible",
    counts: { defs_written: written, defs_unseen: unseen, unseen_imported_and_called: called } });

test("only preceding outputs count, context is shown first and confirmed additions carry at Stop", () => {
    const h = new PatchHistory();
    const patch = write(["def impl(): pass"]);
    assert.deepEqual(h.measure("def\tvisible", [patch, output("import impl\nimpl()"), patch,
        write(["def context(): pass", "def visible(): pass"], ["def  context()"])]),
        [counts(1, 1, 0), counts(1, 1, 1), counts(2, 0, 0)]);
    assert.deepEqual(h.measure("", [patch]), [counts(1, 0, 0)]);
    h.measure("", [output("import other\nother()")]);
    assert.deepEqual(h.measure("", [write(["def other(): pass"])]), [counts(1, 1, 0)]);
});

test("Unicode bindings, multiline imports, stdlib qualifiers, word boundaries and distinct names", () => {
    assert.equal(standardModules.size, 297);
    assert.equal(createHash("sha256").update([...standardModules].join("\n") + "\n").digest("hex"),
        "e2ba5190b737aeb8896b8e0deb8e0f2094d2cac52abdadf41a30e05c15f7bba3");
    const text = "from café import (\n α as β,\n thing)\nthing()\nimport π as 名\n名.lookup()\n"
        + "import os as outside\noutside.blocked()\nimport vendor as json\njson.filtered()";
    const code = ["thing", "thing", "lookup", "blocked", "filtered", "test_skip"].map(n => `async def ${n}(): pass`);
    assert.deepEqual(new PatchHistory().measure("def thingπ", [output(text), write(code)]), [counts(4, 4, 2)]);
});

test("saturate only after measuring the entire write", () => {
    const code = Array.from({ length: 70 }, (_, i) => `def n${i}(): pass`);
    assert.deepEqual(new PatchHistory().measure("", [output("import n69\nn69()"), write(code)]), [counts(64, 64, 1)]);
});

test("accept exact Astra and Sol model IDs only, and never change model within a session", async () => {
    for (const model of ["gpt-6.3-astra", "gpt-6.2-sol", "sol", "other", ""]) {
        let calls = 0;
        const checks = new CodexChecks({ ...start, model }, async counts => { calls++; return clear(counts); });
        await checks.accept({ ...prompt("1"), model });
        await complete(checks, { ...edit("1", "id", "def example(): pass"), model });
        const first = await checks.accept({ ...stop("1"), model });
        const expected = ["gpt-6.3-astra", "gpt-6.2-sol"].includes(model) ? 1 : 0;
        assert.equal(first?.coverage.checked, expected);
        assert.equal(calls, expected);
        const switched = model === astraModel ? "gpt-6.2-sol" : astraModel;
        await checks.accept({ ...prompt("2"), model: switched });
        await complete(checks, { ...edit("2", "id", "def example(): pass"), model: switched });
        assert.equal((await checks.accept({ ...stop("2"), model: switched }))?.coverage.checked, 0);
        assert.equal(calls, expected);
    }
});
