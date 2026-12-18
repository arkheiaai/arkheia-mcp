// run_together: DeepSeek V4.1 Flash goes through the hosted Arkheia service; other models go direct to Together.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { HOSTED_TOGETHER_MODELS, isHostedTogetherModel, run_together_hosted } from '../src/hosted-together.js';
import { call_together } from '../src/providers.js';

const MODEL = "deepseek-ai/DeepSeek-V4.1-Flash-1214";
const HOSTED = "https://hosted.example.test";
const ARK = "ak_test_secret_123456";
const TOG = "tg_test_secret_654321";
const GOOD_BLOCK = { risk: "LOW", assessed: true, detection_id: "det_abc123", not_assessed_reason: null,
    evidence_depth_limited: false, gate_action: "advise", model: MODEL, risk_demoted_from: null, guidance: null, candidate_alert: null };

type Seen = { url: string; init: any };
const realFetch = globalThis.fetch;
function stub(seen: Seen[], status: number, body: any) {
    (globalThis as any).fetch = async (url: any, init: any = {}) => {
        seen.push({ url: String(url), init });
        return new Response(typeof body === "string" ? body : JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    };
}
const completion = (extra: any = {}) => ({ choices: [{ message: { content: "print(1)" }, finish_reason: "stop" }], usage: { completion_tokens: 3 }, ...extra });

async function withEnv<T>(fn: () => Promise<T>): Promise<T> {
    const saved = process.env.TOGETHER_API_KEY;
    process.env.TOGETHER_API_KEY = TOG;
    try { return await fn(); } finally {
        (globalThis as any).fetch = realFetch;
        if (saved === undefined) delete process.env.TOGETHER_API_KEY; else process.env.TOGETHER_API_KEY = saved;
    }
}

test("the hosted list holds exactly the DeepSeek V4.1 Flash model", () => {
    assert.deepEqual([...HOSTED_TOGETHER_MODELS], [MODEL]);
    assert.equal(isHostedTogetherModel(MODEL), true);
    assert.equal(isHostedTogetherModel("moonshotai/Kimi-K2.5"), false);
});

test("hosted route: URL, three headers with mode code, verdict from the arkheia block", async () => {
    const seen: Seen[] = [];
    const r: any = await withEnv(async () => { stub(seen, 200, completion({ arkheia: GOOD_BLOCK })); return run_together_hosted("write x", MODEL, "code", HOSTED, ARK); });
    assert.equal(seen.length, 1);
    assert.equal(seen[0].url, `${HOSTED}/v1/chat/completions`);
    const h = new Headers(seen[0].init.headers);
    assert.equal(h.get("x-arkheia-key"), ARK);
    assert.equal(h.get("x-together-key"), TOG);
    assert.equal(seen[0].init.headers["X-Arkheia-Mode"], "code");
    assert.equal(seen[0].init.redirect, "error");
    assert.equal(JSON.parse(seen[0].init.body).model, MODEL);
    assert.equal(r.response, "print(1)");
    assert.equal(r.arkheia.risk_level, "LOW");
    assert.equal(r.arkheia.assessed, true);
    assert.equal(r.arkheia.detection_id, "det_abc123");
    assert.equal(r.arkheia.reportable, true);
    assert.equal(r.arkheia.report_with, "arkheia_report");
    assert.ok(!JSON.stringify(r).includes(ARK) && !JSON.stringify(r).includes(TOG), "no key in the result");
});

test("a base URL ending in /v1 is not doubled", async () => {
    const seen: Seen[] = [];
    await withEnv(async () => { stub(seen, 200, completion({ arkheia: GOOD_BLOCK })); return run_together_hosted("p", MODEL, "code", "https://api.example.test/v1/", ARK); });
    assert.equal(seen[0].url, "https://api.example.test/v1/chat/completions");
});

test("no mode header when mode is omitted; reply without a verdict is not checked, never LOW", async () => {
    const seen: Seen[] = [];
    const r: any = await withEnv(async () => { stub(seen, 200, completion()); return run_together_hosted("p", MODEL, undefined, HOSTED, ARK); });
    assert.equal(new Headers(seen[0].init.headers).has("x-arkheia-mode"), false);
    assert.equal(r.response, "print(1)");
    assert.equal(r.arkheia.risk_level, "NOT_ASSESSED");
    assert.equal(r.arkheia.assessed, false);
    assert.equal(r.arkheia.reportable, false);
    assert.ok(!JSON.stringify(r).includes('"LOW"'));
});

for (const [name, block] of [
    ["missing", undefined], ["a string", "LOW"], ["an array", []], ["null", null],
    ["assessed false", { ...GOOD_BLOCK, assessed: false, not_assessed_reason: "no_figures" }],
    ["risk not a band", { ...GOOD_BLOCK, risk: "FINE" }],
    ["assessed true but evidence limited", { ...GOOD_BLOCK, evidence_depth_limited: true }],
] as Array<[string, any]>) {
    test(`arkheia block ${name} in code mode: not checked, never LOW`, async () => {
        const seen: Seen[] = [];
        const r: any = await withEnv(async () => { stub(seen, 200, completion(block === undefined ? {} : { arkheia: block })); return run_together_hosted("p", MODEL, "code", HOSTED, ARK); });
        assert.equal(r.arkheia.risk_level, "NOT_ASSESSED");
        assert.equal(r.arkheia.assessed, false);
        assert.notEqual(r.arkheia.risk_level, "LOW");
    });
}

test("a MEDIUM verdict is passed through", async () => {
    const seen: Seen[] = [];
    const r: any = await withEnv(async () => { stub(seen, 200, completion({ arkheia: { ...GOOD_BLOCK, risk: "MEDIUM" } })); return run_together_hosted("p", MODEL, "code", HOSTED, ARK); });
    assert.equal(r.arkheia.risk_level, "MEDIUM");
    assert.equal(r.arkheia.assessed, true);
});

test("429 with events_limit_exceeded gives the monthly limit message", async () => {
    const seen: Seen[] = [];
    const r: any = await withEnv(async () => { stub(seen, 429, { error: { code: "events_limit_exceeded" } }); return run_together_hosted("p", MODEL, "code", HOSTED, ARK); });
    assert.match(r.error, /monthly allowance/);
    assert.equal(r.arkheia.risk_level, "NOT_ASSESSED");
});

test("429 without that code is a plain rate limit message", async () => {
    const seen: Seen[] = [];
    const r: any = await withEnv(async () => { stub(seen, 429, { detail: "slow down" }); return run_together_hosted("p", MODEL, "code", HOSTED, ARK); });
    assert.match(r.error, /rate limiting/);
});

test("401 and 400 give plain messages and never echo keys or the service's detail", async () => {
    for (const [status, re] of [[401, /did not accept your Arkheia key/], [400, /Together/]] as const) {
        const seen: Seen[] = [];
        const r: any = await withEnv(async () => { stub(seen, status, { detail: `bad ${ARK} ${TOG}` }); return run_together_hosted("p", MODEL, "code", HOSTED, ARK); });
        assert.match(r.error, re);
        assert.ok(!JSON.stringify(r).includes(ARK) && !JSON.stringify(r).includes(TOG));
        assert.equal(r.arkheia.assessed, false);
    }
});

test("no Arkheia key or no Together key: nothing is sent", async () => {
    const seen: Seen[] = [];
    const a: any = await withEnv(async () => { stub(seen, 200, completion()); return run_together_hosted("p", MODEL, "code", HOSTED, undefined); });
    assert.match(a.error, /ARKHEIA_API_KEY/);
    const saved = process.env.TOGETHER_API_KEY; delete process.env.TOGETHER_API_KEY;
    try { stub(seen, 200, completion()); const b: any = await run_together_hosted("p", MODEL, "code", HOSTED, ARK); assert.match(b.error, /TOGETHER_API_KEY/); }
    finally { (globalThis as any).fetch = realFetch; if (saved !== undefined) process.env.TOGETHER_API_KEY = saved; }
    assert.equal(seen.length, 0);
});

test("a network failure is not checked, with no key in the message", async () => {
    const r: any = await withEnv(async () => {
        (globalThis as any).fetch = async () => { throw new TypeError("fetch failed"); };
        return run_together_hosted("p", MODEL, "code", HOSTED, ARK);
    });
    assert.equal(r.arkheia.assessed, false);
    assert.ok(!JSON.stringify(r).includes(ARK));
});

test("other models still go direct to Together", async () => {
    const seen: Seen[] = [];
    await withEnv(async () => { stub(seen, 200, completion()); return call_together("p", "moonshotai/Kimi-K2.5"); });
    assert.equal(seen.length, 1);
    assert.equal(seen[0].url, "https://api.together.xyz/v1/chat/completions");
});

test("a non-https hosted URL is refused before any request: neither key is sent", async () => {
    await withEnv(async () => {
        const seen: Seen[] = [];
        stub(seen, 200, completion({ arkheia: GOOD_BLOCK }));
        for (const bad of ["http://api.arkheia.ai", "ftp://api.arkheia.ai", "http://hosted.example.test", "garbage", ""]) {
            const r = await run_together_hosted("p", MODEL, "code", bad, ARK);
            assert.equal(r.arkheia.assessed, false, bad);
            assert.equal(r.arkheia.risk_level, "NOT_ASSESSED", bad);
            assert.equal(r.response, "");
            assert.doesNotMatch(JSON.stringify(r), new RegExp(ARK + "|" + TOG));
        }
        assert.equal(seen.length, 0, "no fetch call");
    });
});

test("http is allowed only for loopback hosts", async () => {
    await withEnv(async () => {
        for (const ok of ["http://localhost:8099", "http://127.0.0.1:8099", "http://[::1]:8099"]) {
            const seen: Seen[] = [];
            stub(seen, 200, completion({ arkheia: GOOD_BLOCK }));
            const r = await run_together_hosted("p", MODEL, "code", ok, ARK);
            assert.equal(seen.length, 1, ok);
            assert.equal(r.arkheia.risk_level, "LOW", ok);
        }
    });
});

test("a block stamped for a different model fails closed", async () => {
    await withEnv(async () => {
        const seen: Seen[] = [];
        stub(seen, 200, completion({ arkheia: { ...GOOD_BLOCK, model: "some-other/Model" } }));
        const r = await run_together_hosted("p", MODEL, "code", HOSTED, ARK);
        assert.equal(r.arkheia.assessed, false);
        assert.equal(r.arkheia.risk_level, "NOT_ASSESSED");
    });
});

test("a hosted result carries no confidence key", async () => {
    await withEnv(async () => {
        const seen: Seen[] = [];
        stub(seen, 200, completion({ arkheia: { ...GOOD_BLOCK, confidence: 0.93 } }));
        const r = await run_together_hosted("p", MODEL, "code", HOSTED, ARK);
        assert.equal(r.arkheia.risk_level, "LOW");
        assert.equal("confidence" in r.arkheia, false);
    });
});
