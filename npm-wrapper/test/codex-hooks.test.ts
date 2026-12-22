import assert from "node:assert/strict";
import { test } from "node:test";
import { CodexPatchSession } from "../src/codex-hooks.js";

const start = { session_id: "session", model: "gpt-6.3-astra", source: "startup" };
const response = [
    "Exit code: 0", "Wall time: 0.1 seconds", "Output:",
    "Success. Updated the following files:", "A module.py", "",
].join("\n");

const session = () => new CodexPatchSession(start, start.model);
const turn = (turn_id: string) => ({ session_id: start.session_id, model: start.model, turn_id });
const prompt = (id: string) => ({ ...turn(id), hook_event_name: "UserPromptSubmit" as const, prompt: "Write an edit." });
const stop = (id: string) => ({ ...turn(id), hook_event_name: "Stop" as const });

function pre(id: string, tool_use_id: string, parent_tool_use_id?: string) {
    return {
        ...turn(id), tool_use_id, parent_tool_use_id, tool_name: "apply_patch",
        hook_event_name: "PreToolUse" as const,
        tool_input: { command: "*** Begin Patch\n*** Add File: module.py\n+def example(): pass\n*** End Patch" },
    };
}

function post(before: ReturnType<typeof pre>) {
    return { ...before, hook_event_name: "PostToolUse" as const, tool_response: response };
}

function completedEdit(state: CodexPatchSession, id: string, toolId = "patch") {
    const before = pre(id, toolId);
    assert.equal(state.accept(before), undefined);
    assert.equal(state.accept(post(before)), undefined);
}

function expectPatch(state: CodexPatchSession, turnId: string, toolId = "patch", failedEdits = 0, unassessedEdits = 0) {
    assert.deepEqual(state.accept(stop(turnId)), {
        status: "observed", turnId, failedEdits, unassessedEdits,
        patches: [{ toolUseId: toolId, patch: { environmentId: undefined, shown: [], addedPython: ["def example(): pass"] } }],
    });
}

test("skips a positively identified failure and preserves same-turn and later edits", () => {
    const state = session();
    state.accept(prompt("one"));
    const failure = pre("one", "failed-patch");
    state.accept(failure);
    state.recordToolFailure({ ...failure, outcome: "failed" });
    state.recordToolFailure({ ...failure, outcome: "failed" });
    completedEdit(state, "one");
    expectPatch(state, "one", "patch", 1);

    state.accept(prompt("two"));
    completedEdit(state, "two", "failed-patch");
    expectPatch(state, "two", "failed-patch");
});

test("counts each pre-only edit once and keeps paired edits in order across turns", () => {
    const state = session();
    state.accept(prompt("one"));
    const missing = pre("one", "missing-before");
    state.accept({ ...missing, tool_input: { command: missing.tool_input.command.replace("example", "unseen") } });
    completedEdit(state, "one", "first-paired");
    const retry = pre("one", "missing-between");
    state.accept(retry);
    state.accept(retry);
    completedEdit(state, "one", "second-paired");
    state.accept(pre("one", "missing-after"));
    const first = state.accept(stop("one"));
    assert.equal(first?.status, "observed");
    assert.equal(first.unassessedEdits, 3);
    assert.equal(first.failedEdits, 0);
    assert.deepEqual(first.patches, ["first-paired", "second-paired"].map(toolUseId => ({
        toolUseId, patch: { environmentId: undefined, shown: [], addedPython: ["def example(): pass"] },
    })));

    state.accept(prompt("two"));
    completedEdit(state, "two");
    const second = state.accept(stop("two"));
    assert.equal(second?.status, "observed");
    assert.equal(second.unassessedEdits, 0);
    assert.deepEqual(second.patches.map(({ toolUseId }) => toolUseId), ["patch"]);
    const checked = first.patches.length + second.patches.length;
    assert.equal(checked / (checked + first.unassessedEdits + second.unassessedEdits), 3 / 6);
});

test("losing a success callback removes the edit and its definition from later history inputs", () => {
    const definition = "def example(): pass";
    for (const deliverPost of [true, false]) {
        const state = session();
        state.accept(prompt("one"));
        const before = pre("one", "first-write");
        state.accept(before);
        if (deliverPost) state.accept(post(before));
        const first = state.accept(stop("one"));
        assert.equal(first?.status, "observed");
        assert.equal(first.unassessedEdits, deliverPost ? 0 : 1);
        const retained = first.patches.flatMap(({ patch }) => [...patch.shown, ...patch.addedPython]);
        assert.deepEqual(retained, deliverPost ? [definition] : []);

        state.accept(prompt("two"));
        completedEdit(state, "two", "later-write");
        const second = state.accept(stop("two"));
        assert.equal(second?.status, "observed");
        assert.deepEqual(second.patches.flatMap(({ patch }) => patch.addedPython), [definition]);
        assert.deepEqual(second.patches.flatMap(({ patch }) => patch.shown), []);
    }
});

test("excludes the intercepted shell child and accepts a later dedicated pair", () => {
    const state = session();
    state.accept(prompt("one"));
    state.accept({ ...pre("one", "shell"), tool_name: "Bash", tool_input: { command: "synthetic shell command" } });
    const child = pre("one", "child", "shell");
    state.accept(child);
    state.accept(post(child));
    completedEdit(state, "one");
    expectPatch(state, "one");
});

test("withholds a nested patch with absent or inconsistent ancestry", () => {
    for (const addParent of [false, true]) {
        const state = session();
        state.accept(prompt("one"));
        if (addParent) state.accept(pre("one", "parent"));
        const child = pre("one", "child", "parent");
        state.accept(child);
        state.accept(post(child));
        assert.deepEqual(state.accept(stop("one")), { status: "not-checked", turnId: "one", reason: "tool-order" });
    }
});

test("an intercepted shell needs a corroborated child post to account for its missing post", () => {
    const state = session();
    state.accept(prompt("one"));
    state.accept({ ...pre("one", "shell"), tool_name: "Bash" });
    const child = pre("one", "child", "shell");
    state.accept(child);
    state.accept({ ...post(child), tool_response: response.replace("module.py", "another.py") });
    assert.deepEqual(state.accept(stop("one")), { status: "not-checked", turnId: "one", reason: "unverified-patch" });
});

test("deduplicates matching observations and rejects conflicting pairs and repeats", () => {
    const state = session();
    state.accept(prompt("one"));
    state.accept(prompt("one"));
    const before = pre("one", "patch");
    state.accept(before);
    state.accept({ ...before, tool_input: { ...before.tool_input } });
    state.accept(post(before));
    state.accept(post(before));
    expectPatch(state, "one");
    assert.equal(state.accept(stop("one")), undefined);

    for (const mismatch of [
        { tool_name: "Bash" }, { tool_input: { command: "different" } }, { parent_tool_use_id: "shell" },
        { tool_response: "conflicting success result" },
    ]) {
        const other = session();
        other.accept(prompt("one"));
        other.accept(before);
        other.accept(post(before));
        other.accept({ ...post(before), ...mismatch });
        assert.deepEqual(other.accept(stop("one")), { status: "not-checked", turnId: "one", reason: "delivery-loss" });
    }
});

test("explicit loss and an orphan post discard pending edits and suspend later turns", () => {
    for (const loseDelivery of [
        (state: CodexPatchSession) => state.deliveryLost(),
        (state: CodexPatchSession) => state.accept(post(pre("one", "missing-pre"))),
        (state: CodexPatchSession) => state.accept(prompt("two")),
    ]) {
        const state = session();
        state.accept(prompt("one"));
        completedEdit(state, "one");
        loseDelivery(state);
        assert.deepEqual(state.accept(stop("one")), { status: "not-checked", turnId: "one", reason: "delivery-loss" });

        state.accept(prompt("two"));
        completedEdit(state, "two");
        assert.deepEqual(state.accept(stop("two")), { status: "not-checked", turnId: "two", reason: "delivery-loss" });
    }

    const fresh = session();
    fresh.accept(prompt("new"));
    completedEdit(fresh, "new");
    expectPatch(fresh, "new");
});

test("withholds overlapping root calls regardless of their completion order", () => {
    const state = session();
    state.accept(prompt("one"));
    const first = pre("one", "first");
    const second = pre("one", "second");
    state.accept(first);
    state.accept(second);
    state.accept(post(first));
    state.accept(post(second));
    assert.deepEqual(state.accept(stop("one")), { status: "not-checked", turnId: "one", reason: "tool-order" });
});

test("child and foreign-session callbacks cannot complete a root tool call", () => {
    const state = session();
    state.accept(prompt("one"));
    const before = pre("one", "patch");
    state.accept(before);
    state.accept({ ...post(before), session_id: "another-session" });
    assert.deepEqual(state.accept(stop("one")), {
        status: "observed", turnId: "one", patches: [], failedEdits: 0, unassessedEdits: 1,
    });

    const other = session();
    other.accept(prompt("two"));
    completedEdit(other, "two");
    other.accept({ ...post(pre("two", "patch")), agent_id: "child", model: "child-model" });
    assert.equal(other.accept({ ...stop("two"), agent_id: "child" }), undefined);
    assert.deepEqual(other.accept(stop("two")), { status: "not-checked", turnId: "two", reason: "subagent-activity" });
});

test("resume, a changed model, compaction and interrupts leave checking unavailable", () => {
    const compact = { ...turn("one"), hook_event_name: "PreCompact" as const };
    const cases: Array<[CodexPatchSession, (state: CodexPatchSession) => void]> = [
        [new CodexPatchSession({ ...start, source: "resume" }, start.model), () => {}],
        [new CodexPatchSession(start, "unapproved-model"), () => {}],
        [session(), state => state.accept({ ...prompt("one"), model: "changed-model" })],
        [session(), state => state.accept(compact)],
        [session(), state => state.accept({ session_id: start.session_id, hook_event_name: "Interrupt" })],
    ];
    for (const [state, disrupt] of cases) {
        state.accept(prompt("one"));
        completedEdit(state, "one");
        disrupt(state);
        assert.deepEqual(state.accept(stop("one")), { status: "not-checked", turnId: "one", reason: "session-unavailable" });
        state.accept(prompt("two"));
        completedEdit(state, "two");
        assert.deepEqual(state.accept(stop("two")), { status: "not-checked", turnId: "two", reason: "session-unavailable" });
    }
});
