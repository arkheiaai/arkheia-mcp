// Your own DeepSeek server: config validation, setup probe, and run_endpoint.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { callEndpoint, configPath, loadEndpoints, probeEndpoint, validateEntry } from '../src/endpoints.js';
import { run_endpoint } from '../src/selfhost.js';
import { runEndpointCli } from '../src/endpoint-cli.js';

const MODEL = "deepseek-ai/DeepSeek-V4.1-Flash-1214";
const HOSTED = "https://hosted.example.test";
const ARK = "ak_test_secret_123456";
const MYKEY = "sk_mine_secret_987654";
const BASE = "https://my-server.example.test/v1";
const ENTRY = { base_url: BASE, model: "dsv4-flash", key_env: "MY_DEEPSEEK_KEY" };
const realFetch = globalThis.fetch;

const lps = (n: number) => Array.from({ length: n }, (_, i) => ({ token: "t" + i, logprob: -0.1, top_logprobs: [] }));
const completion = (over: any = {}) => ({
    model: "dsv4-flash",
    choices: [{ message: { content: "def add(a, b):\n    return a + b" }, finish_reason: "stop", logprobs: { content: lps(25) } }],
    usage: { completion_tokens: 40, completion_tokens_details: { reasoning_tokens: 12 } },
    ...over,
});
const GOOD_BLOCK = { risk_level: "LOW", assessed: true, detection_id: "det_abc123", not_assessed_reason: null, evidence_depth_limited: false,
    model: MODEL, risk_demoted_from: null, candidate_alert: null, confidence: 0.9, host_confirmation: "unconfirmed" };

type Seen = { url: string; init: any };
function route(seen: Seen[], handlers: { endpoint?: () => Response; detect?: () => Response }) {
    (globalThis as any).fetch = async (url: any, init: any = {}) => {
        seen.push({ url: String(url), init });
        const u = String(url);
        if (u.startsWith(BASE) && handlers.endpoint) return handlers.endpoint();
        if (u.startsWith(HOSTED) && handlers.detect) return handlers.detect();
        throw new TypeError("fetch failed");
    };
}
const json = (b: any, status = 200) => new Response(JSON.stringify(b), { status, headers: { "content-type": "application/json" } });

async function withHome<T>(fn: (home: string) => Promise<T>): Promise<T> {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "ark-ep-"));
    const saved = { HOME: process.env.HOME, K: process.env.MY_DEEPSEEK_KEY, H: process.env.ARKHEIA_HOSTED_URL };
    process.env.HOME = home; process.env.MY_DEEPSEEK_KEY = MYKEY; delete process.env.ARKHEIA_HOSTED_URL;
    try { return await fn(home); } finally {
        (globalThis as any).fetch = realFetch;
        process.env.HOME = saved.HOME;
        if (saved.K === undefined) delete process.env.MY_DEEPSEEK_KEY; else process.env.MY_DEEPSEEK_KEY = saved.K;
        if (saved.H !== undefined) process.env.ARKHEIA_HOSTED_URL = saved.H;
        fs.rmSync(home, { recursive: true, force: true });
    }
}

// ── config validation ───────────────────────────────────────────────
test("validateEntry accepts https and loopback http, strips trailing slash", () => {
    assert.equal((validateEntry({ ...ENTRY, base_url: BASE + "/" }) as any).entry.base_url, BASE);
    assert.equal(validateEntry({ base_url: "http://127.0.0.1:8000/v1", model: "m" }).ok, true);
    assert.equal(validateEntry({ base_url: "http://localhost:8000/v1", model: "m" }).ok, true);
});

test("validateEntry refuses http off this machine, Arkheia origins, bad key_env, credentials", () => {
    const bad = (e: any) => assert.equal(validateEntry(e).ok, false, JSON.stringify(e));
    bad({ base_url: "http://my-server.example.test/v1", model: "m" });
    bad({ base_url: "https://api.arkheia.ai/v1", model: "m" });
    bad({ base_url: "https://API.ARKHEIA.AI:443/v1", model: "m" });
    bad({ base_url: "not a url", model: "m" });
    bad({ base_url: "ftp://x.example.test", model: "m" });
    bad({ base_url: "https://u:p@x.example.test/v1", model: "m" });
    bad({ ...ENTRY, key_env: "sk_live_abc123" });
    bad({ ...ENTRY, key_env: "lower_case" });
    bad({ ...ENTRY, key_env: "A B" });
    bad({ base_url: BASE });
    bad(null);
    process.env.ARKHEIA_HOSTED_URL = "https://custom-hosted.example.test";
    try { bad({ base_url: "https://custom-hosted.example.test/v1", model: "m" }); } finally { delete process.env.ARKHEIA_HOSTED_URL; }
});

test("loadEndpoints ignores an invalid entry with a stderr note and never crashes, never echoes the value", async () => {
    await withHome(async (home) => {
        fs.mkdirSync(path.join(home, ".arkheia"));
        fs.writeFileSync(configPath(), JSON.stringify({ api_key: "ak_x", endpoints: {
            [MODEL]: { base_url: "http://evil.example.test/v1", model: "m", key_env: "sk_live_SECRETVALUE" },
            "other/Model-1": ENTRY, "bad id with spaces": ENTRY,
        } }));
        const notes: string[] = [];
        const eps = loadEndpoints((m) => notes.push(m));
        assert.deepEqual(Object.keys(eps), ["other/Model-1"]);
        assert.ok(notes.length >= 2);
        assert.doesNotMatch(notes.join(""), /SECRETVALUE|evil\.example/);
        fs.writeFileSync(configPath(), "{ not json");
        assert.deepEqual(loadEndpoints(() => {}), {});
        fs.writeFileSync(configPath(), JSON.stringify({ endpoints: [1] }));
        assert.deepEqual(loadEndpoints(() => {}), {});
    });
});

// ── probe ───────────────────────────────────────────────────────────
async function probeWith(resp: () => Response) {
    const seen: Seen[] = [];
    return await withHome(async () => { route(seen, { endpoint: resp }); return { r: await probeEndpoint(ENTRY), seen }; });
}

test("probe passes on a full reply and sends the exact request with the key only to that server", async () => {
    const { r, seen } = await probeWith(() => json(completion()));
    assert.equal(r.probe, "pass");
    assert.equal(seen.length, 1);
    assert.equal(seen[0].url, `${BASE}/chat/completions`);
    assert.equal(seen[0].init.redirect, "error");
    assert.equal(seen[0].init.headers.Authorization, `Bearer ${MYKEY}`);
    const body = JSON.parse(seen[0].init.body);
    assert.equal(body.model, "dsv4-flash"); assert.equal(body.logprobs, true); assert.equal(body.top_logprobs, 5);
    assert.equal(body.stream, false); assert.ok(body.max_tokens === 4096);
});

test("probe fails with a plain reason for each missing thing", async () => {
    const cases: Array<[string, () => Response, RegExp]> = [
        ["no logprobs", () => json(completion({ choices: [{ message: { content: "x" }, finish_reason: "stop" }] })), /log-probabilities/],
        ["19 logprobs", () => json(completion({ choices: [{ message: { content: "x" }, finish_reason: "stop", logprobs: { content: lps(19) } }] })), /log-probabilities/],
        ["no reasoning count", () => json(completion({ usage: { completion_tokens: 5 } })), /thinking-token/],
        ["negative reasoning", () => json(completion({ usage: { completion_tokens: 5, completion_tokens_details: { reasoning_tokens: -1 } } })), /thinking-token/],
        ["no completion count", () => json(completion({ usage: { completion_tokens_details: { reasoning_tokens: 3 } } })), /completion-token/],
        ["empty content", () => json(completion({ choices: [{ message: { content: " " }, logprobs: { content: lps(30) } }] })), /no reply text/],
        ["wrong model", () => json(completion({ model: "something-else" })), /reports model something-else; re-run endpoint set with --server-model something-else/],
        ["ran out", () => json(completion({ choices: [{ message: { content: "" }, finish_reason: "length", logprobs: { content: lps(30) } }] })), /ran out of room; the server may cap output/],
        ["http 500", () => json({ error: MYKEY }, 500), /HTTP 500/],
        ["http 401", () => json({}, 401), /did not accept the key/],
    ];
    for (const [name, resp, re] of cases) {
        const { r } = await probeWith(resp);
        assert.equal(r.probe, "fail", name);
        assert.match(r.reason, re, name);
        assert.ok(!r.reason.includes(MYKEY), name);
    }
});

test("probe: unreachable server and unset key variable", async () => {
    await withHome(async () => {
        (globalThis as any).fetch = async () => { throw new TypeError("fetch failed"); };
        const r = await probeEndpoint(ENTRY);
        assert.equal(r.probe, "fail"); assert.match(r.reason, /could not be reached/);
        delete process.env.MY_DEEPSEEK_KEY;
        const seen: Seen[] = []; route(seen, { endpoint: () => json(completion()) });
        const r2 = await probeEndpoint(ENTRY);
        assert.equal(r2.probe, "fail"); assert.match(r2.reason, /MY_DEEPSEEK_KEY is not set/); assert.equal(seen.length, 0);
    });
});

test("a local server with no key sends no Authorization header", async () => {
    await withHome(async () => {
        const seen: Seen[] = [];
        (globalThis as any).fetch = async (u: any, init: any) => { seen.push({ url: String(u), init }); return json(completion()); };
        const r = await callEndpoint({ base_url: "http://127.0.0.1:8000/v1", model: "dsv4-flash" }, "p", 100, 5000);
        assert.equal(r.ok, true);
        assert.equal(seen[0].init.headers.Authorization, undefined);
    });
});

// ── setup command ───────────────────────────────────────────────────
test("endpoint set writes mode 0600, never the key, records the probe; list and remove work", async () => {
    await withHome(async () => {
        const seen: Seen[] = []; route(seen, { endpoint: () => json(completion()) });
        fs.mkdirSync(path.dirname(configPath()), { recursive: true });
        fs.writeFileSync(configPath(), JSON.stringify({ api_key: "ak_keep_me" }));
        assert.equal(await runEndpointCli(["set", "--model", MODEL, "--base-url", BASE, "--server-model", "dsv4-flash", "--key-env", "MY_DEEPSEEK_KEY"]), 0);
        const text = fs.readFileSync(configPath(), "utf8");
        assert.doesNotMatch(text, new RegExp(MYKEY));
        const cfg = JSON.parse(text);
        assert.equal(cfg.api_key, "ak_keep_me");
        assert.deepEqual(cfg.endpoints[MODEL], { base_url: BASE, model: "dsv4-flash", key_env: "MY_DEEPSEEK_KEY", probe: "pass", probe_reason: "ok" });
        assert.equal(fs.statSync(configPath()).mode & 0o777, 0o600);
        assert.deepEqual(fs.readdirSync(path.dirname(configPath())).filter((f) => f.endsWith(".tmp")), []);
        assert.equal(await runEndpointCli(["list"]), 0);
        assert.equal(await runEndpointCli(["remove", "--model", MODEL]), 0);
        assert.equal(JSON.parse(fs.readFileSync(configPath(), "utf8")).endpoints[MODEL], undefined);
    });
});

test("endpoint set saves a failed probe with its reason; refuses bad input and other models without saving or probing", async () => {
    await withHome(async () => {
        const seen: Seen[] = []; route(seen, { endpoint: () => json(completion({ usage: { completion_tokens: 3 } })) });
        assert.equal(await runEndpointCli(["set", "--model", MODEL, "--base-url", BASE, "--server-model", "dsv4-flash"]), 0);
        const e = JSON.parse(fs.readFileSync(configPath(), "utf8")).endpoints[MODEL];
        assert.equal(e.probe, "fail"); assert.match(e.probe_reason, /thinking-token/);
        const n = seen.length;
        assert.equal(await runEndpointCli(["set", "--model", MODEL, "--base-url", "http://remote.example.test/v1", "--server-model", "m"]), 2);
        assert.equal(await runEndpointCli(["set", "--model", MODEL, "--base-url", "https://api.arkheia.ai/v1", "--server-model", "m"]), 2);
        assert.equal(await runEndpointCli(["set", "--model", MODEL, "--base-url", BASE, "--server-model", "m", "--key-env", "sk-abc"]), 2);
        assert.equal(await runEndpointCli(["set", "--model", "moonshotai/Kimi-K2.5", "--base-url", BASE, "--server-model", "m"]), 2);
        assert.equal(await runEndpointCli(["set", "--model", MODEL]), 2);
        assert.equal(seen.length, n, "no probe for refused input");
    });
});

// ── run_endpoint ────────────────────────────────────────────────────
async function runWith(handlers: { endpoint?: () => Response; detect?: () => Response }, mode: "code" | null = "code", model = MODEL) {
    const seen: Seen[] = [];
    const r: any = await withHome(async () => { route(seen, handlers); return run_endpoint("write add", model, mode ?? undefined, HOSTED, ARK, { [MODEL]: ENTRY }); });
    return { r, seen };
}

test("run_endpoint happy path: exact detect request, headers, keys go only to their own host", async () => {
    const { r, seen } = await runWith({ endpoint: () => json(completion()), detect: () => json(GOOD_BLOCK) });
    assert.equal(seen.length, 2);
    const [ep, det] = seen;
    assert.equal(ep.url, `${BASE}/chat/completions`);
    assert.equal(ep.init.headers.Authorization, `Bearer ${MYKEY}`);
    assert.ok(!JSON.stringify(ep.init).includes(ARK));
    assert.equal(det.url, `${HOSTED}/v1/detect`);
    assert.equal(det.init.method, "POST");
    assert.equal(det.init.redirect, "error");
    assert.deepEqual(det.init.headers, { "Content-Type": "application/json", "x-arkheia-key": ARK, "X-Arkheia-Served-By": "selfhost-openai", "X-Arkheia-Mode": "code" });
    assert.ok(!JSON.stringify(det.init).includes(MYKEY), "the server key never goes to Arkheia");
    assert.equal(JSON.parse(ep.init.body).max_tokens, 8192);
    assert.deepEqual(JSON.parse(det.init.body), {
        model: MODEL, response: "def add(a, b):\n    return a + b", logprobs: lps(25),
        signals: { reasoning_tokens: 12, completion_tokens: 40 },
    });
    assert.equal(r.response, "def add(a, b):\n    return a + b");
    assert.equal(r.model, MODEL);
    assert.equal(r.arkheia.risk_level, "LOW"); assert.equal(r.arkheia.assessed, true);
    assert.equal(r.arkheia.detection_id, "det_abc123");
    assert.equal(r.arkheia.host_confirmation, "unconfirmed");
    assert.equal(r.arkheia.reportable, true); assert.equal(r.arkheia.report_with, "arkheia_report");
    assert.ok(!("confidence" in r.arkheia));
    assert.ok(!JSON.stringify(r).includes(MYKEY) && !JSON.stringify(r).includes(ARK));
});

function assertNotChecked(r: any, detectCalled: boolean, seen: Seen[]) {
    assert.equal(r.arkheia.assessed, false);
    assert.notEqual(r.arkheia.risk_level, "LOW");
    assert.ok(!("confidence" in r.arkheia));
    assert.equal(seen.some((s) => s.url.startsWith(HOSTED)), detectCalled);
}

test("run_endpoint fails closed when the server omits the numbers: no detect call", async () => {
    for (const body of [
        completion({ usage: { completion_tokens: 3 } }),
        completion({ usage: { completion_tokens_details: { reasoning_tokens: 1 } } }),
        completion({ choices: [{ message: { content: "x" }, finish_reason: "stop", logprobs: { content: lps(19) } }] }),
        completion({ choices: [{ message: { content: "x" }, finish_reason: "stop" }] }),
    ]) {
        const { r, seen } = await runWith({ endpoint: () => json(body), detect: () => json(GOOD_BLOCK) });
        assertNotChecked(r, false, seen);
    }
});

test("run_endpoint fails closed on endpoint errors, wrong model, truncated reply and no mode", async () => {
    let x = await runWith({ endpoint: () => json({}, 500), detect: () => json(GOOD_BLOCK) }); assertNotChecked(x.r, false, x.seen);
    x = await runWith({ detect: () => json(GOOD_BLOCK) }); assertNotChecked(x.r, false, x.seen); // unreachable
    x = await runWith({ endpoint: () => json(completion({ model: "other" })), detect: () => json(GOOD_BLOCK) }); assertNotChecked(x.r, false, x.seen);
    x = await runWith({ endpoint: () => json(completion({ choices: [{ message: { content: "x" }, finish_reason: "length", logprobs: { content: lps(25) } }] })), detect: () => json(GOOD_BLOCK) });
    assertNotChecked(x.r, false, x.seen);
    x = await runWith({ endpoint: () => json(completion()), detect: () => json(GOOD_BLOCK) }, null);
    assertNotChecked(x.r, false, x.seen); assert.equal(x.r.response.length > 0, true);
});

test("run_endpoint fails closed on detect errors and model mismatch in the verdict", async () => {
    for (const status of [400, 401, 403, 429, 500]) {
        const x = await runWith({ endpoint: () => json(completion()), detect: () => json({ detail: `bad ${ARK} ${MYKEY}` }, status) });
        assertNotChecked(x.r, true, x.seen);
        assert.ok(!JSON.stringify(x.r).includes(ARK) && !JSON.stringify(x.r).includes(MYKEY));
    }
    let x = await runWith({ endpoint: () => json(completion()), detect: () => json({ ...GOOD_BLOCK, model: "other/Model" }) }); assertNotChecked(x.r, true, x.seen);
    x = await runWith({ endpoint: () => json(completion()), detect: () => json({ ...GOOD_BLOCK, assessed: false, not_assessed_reason: "x" }) }); assertNotChecked(x.r, true, x.seen);
    x = await runWith({ endpoint: () => json(completion()), detect: () => json("nope") }); assertNotChecked(x.r, true, x.seen);
});

test("run_endpoint refuses other models, a missing endpoint, a missing Arkheia key and a non-https Arkheia URL before sending anything", async () => {
    let x = await runWith({ endpoint: () => json(completion()) }, "code", "moonshotai/Kimi-K2.5");
    assert.match(x.r.error, /Only DeepSeek V4\.1 Flash/); assert.equal(x.seen.length, 0);
    const seen: Seen[] = [];
    await withHome(async () => {
        route(seen, { endpoint: () => json(completion()), detect: () => json(GOOD_BLOCK) });
        const none: any = await run_endpoint("p", MODEL, "code", HOSTED, ARK, {});
        assert.match(none.error, /No server is saved/);
        const nokey: any = await run_endpoint("p", MODEL, "code", HOSTED, undefined, { [MODEL]: ENTRY });
        assert.match(nokey.error, /ARKHEIA_API_KEY/);
        const http: any = await run_endpoint("p", MODEL, "code", "http://hosted.example.test", ARK, { [MODEL]: ENTRY });
        assert.match(http.error, /not https/);
        const arkEp: any = await run_endpoint("p", MODEL, "code", HOSTED, ARK, { [MODEL]: { ...ENTRY, base_url: HOSTED + "/v1" } });
        assert.equal(arkEp.arkheia.assessed, false);
    });
    assert.equal(seen.length, 0);
});

test("wrong-model message sanitises the reported name", async () => {
    const { r } = await probeWith(() => json(completion({ model: "bad\u0007\nname" + "x".repeat(200) })));
    assert.equal(r.probe, "fail");
    const m = r.reason.match(/reports model (\S+);/)!;
    assert.ok(m[1].length <= 100 && /^[\x20-\x7e]+$/.test(r.reason));
});
