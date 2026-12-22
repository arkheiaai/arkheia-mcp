import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import { hostedScorer, parseScore } from "../src/codex-score.js";

const original = globalThis.fetch;
afterEach(() => { globalThis.fetch = original; });
const counts = { defs_written: 2, defs_unseen: 1, unseen_imported_and_called: 0 };
const reply = (id: string) => ({ request_id: id, detection_id: "abc_123", verdict: "MEDIUM" });

test("only the seven approved fields cross the fixed HTTPS boundary, with an independent ID each time", async () => {
    const ids = new Set<string>();
    globalThis.fetch = async (url, options) => {
        assert.equal(url, "https://api.arkheia.ai/v1/codex/astra/check");
        assert.equal(options?.method, "POST");
        assert.equal(options?.redirect, "error");
        assert.equal(options?.credentials, "omit");
        assert.equal(new Headers(options?.headers).get("X-Arkheia-Key"), "example-key");
        const body = String(options?.body);
        assert.ok(Buffer.byteLength(body) <= 512);
        const data = JSON.parse(body);
        assert.match(data.request_id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
        ids.add(data.request_id);
        assert.deepEqual(data, { source: "patch", origin: "missing", ...counts, client_version: "1.4.0", request_id: data.request_id });
        return Response.json(reply(data.request_id));
    };
    const send = hostedScorer("example-key", "1.4.0", new AbortController().signal);
    const input = { ...counts, extra: "private marker" };
    for (let i = 0; i < 2; i++) assert.deepEqual(await send(input), { status: "alert", detectionId: "abc_123" });
    assert.equal(ids.size, 2);
});

test("reject mismatches, duplicate keys, unknown fields, oversized responses and invalid identifiers", () => {
    const value = reply("a");
    const json = JSON.stringify(value);
    for (const text of [
        '{"request_id":"a","detection_id":"abc","verdict":"LOW","verdict":"MEDIUM"}',
        '{"request_id":"a","detection_id":"abc","verdi\\u0063t":"LOW","verdict":"MEDIUM"}',
        json + " ".repeat(256), "null", "[]", ...[
            { request_id: "b" }, { verdict: "HIGH" }, { detection_id: "a\n" }, { detection_id: "a".repeat(65) },
            { detection_id: ["a"] }, { extra: "no" },
        ].map(change => JSON.stringify({ ...value, ...change }))]) {
        assert.equal(parseScore(text, "a").status, "unavailable");
    }
});

test("no unavailable or revoked request produces a verdict", async () => {
    const active = new AbortController();
    const send = hostedScorer("example-key", "1.4.0", active.signal);
    let calls = 0;
    globalThis.fetch = async () => { calls++; return Response.json({}); };
    for (const bad of [{ defs_written: 0 }, { defs_written: 65 }, { defs_unseen: 0.5 },
        { defs_unseen: 3 }, { unseen_imported_and_called: 2 }, { unseen_imported_and_called: -1 }]) {
        assert.equal((await send({ ...counts, ...bad })).status, "unavailable");
    }
    assert.equal(calls, 0);
    for (const status of [302, 401, 403, 429, 500]) {
        globalThis.fetch = async () => new Response(null, { status });
        assert.equal((await send(counts)).status, "unavailable");
    }
    globalThis.fetch = async () => Response.json({ padding: "x".repeat(257) });
    assert.equal((await send(counts)).status, "unavailable");
    globalThis.fetch = async (_, options) => {
        active.abort();
        return Response.json(reply(JSON.parse(String(options?.body)).request_id));
    };
    assert.deepEqual(await send(counts), { status: "unavailable", reason: "disabled" });
});

test("a Stop deadline cuts off the current and remaining requests without disabling the next turn", async () => {
    const send = hostedScorer("example-key", "1.4.0", new AbortController().signal);
    const deadline = new AbortController();
    let calls = 0;
    let cancelled = false;
    globalThis.fetch = async (_, options) => {
        if (++calls === 1) {
            deadline.abort();
            cancelled = options?.signal?.aborted === true;
        }
        return Response.json(reply(JSON.parse(String(options?.body)).request_id));
    };
    const timeout = { status: "unavailable", reason: "timeout" };
    assert.deepEqual(await send(counts, deadline.signal), timeout);
    assert.ok(cancelled);
    assert.deepEqual(await send(counts, deadline.signal), timeout);
    assert.equal(calls, 1);
    assert.equal((await send(counts, new AbortController().signal)).status, "alert");
    assert.equal(calls, 2);
});
