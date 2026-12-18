// Alert ledger, arkheia_alerts data, the next_step nag and the alerts CLI.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ledgerPath, recordAlert, recordResolution, unresolvedAlerts, nagText, hookLines, shownPath, KEEP_MS, THROTTLE_MS } from '../src/ledger.js';
import { runAlertsCli } from '../src/alerts-cli.js';

async function withHome<T>(fn: (home: string) => Promise<T> | T): Promise<T> {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "ark-led-"));
    const saved = process.env.HOME; process.env.HOME = home;
    try { return await fn(home); } finally { process.env.HOME = saved; fs.rmSync(home, { recursive: true, force: true }); }
}
const NOW = Date.parse("2026-12-18T12:00:00Z");
const blk = (id: string, risk: string, over: any = {}) => ({ assessed: true, risk_level: risk, detection_id: id, ...over });
const lines = () => fs.readFileSync(ledgerPath(), "utf8").trim().split("\n").map((l) => JSON.parse(l));

test("records only HIGH, MEDIUM and unassessed-with-candidate; stores no text; file is 0600", async () => {
    await withHome(() => {
        assert.equal(recordAlert(blk("det_1", "LOW"), "m", NOW), false);
        assert.equal(recordAlert({ assessed: false, risk_level: "NOT_ASSESSED", detection_id: "det_2" }, "m", NOW), false);
        assert.equal(recordAlert(blk("det_3", "HIGH", { response: "SECRET REPLY", evidence: "SECRET", api_key: "ak_x" }), "deepseek-ai/DeepSeek-V4.1-Flash-1214", NOW), true);
        assert.equal(recordAlert(blk("det_4", "MEDIUM"), "m", NOW), true);
        assert.equal(recordAlert({ assessed: false, risk_level: "NOT_ASSESSED", candidate_alert: "HIGH", detection_id: "det_5" }, "m", NOW), true);
        assert.equal(recordAlert(blk("bad id with spaces", "HIGH"), "m", NOW), false);
        assert.equal(recordAlert({ assessed: true, risk_level: "HIGH" }, "m", NOW), false);
        const l = lines();
        assert.deepEqual(l.map((x) => x.detection_id), ["det_3", "det_4", "det_5"]);
        assert.deepEqual(l[0], { detection_id: "det_3", model: "deepseek-ai/DeepSeek-V4.1-Flash-1214", risk: "HIGH", at: new Date(NOW).toISOString(), resolved: false });
        assert.doesNotMatch(fs.readFileSync(ledgerPath(), "utf8"), /SECRET|ak_x/);
        assert.equal(fs.statSync(ledgerPath()).mode & 0o777, 0o600);
        assert.equal(l[2].risk, "HIGH");
    });
});

test("a successful report resolves the alert", async () => {
    await withHome(() => {
        recordAlert(blk("det_a", "HIGH"), "m", NOW); recordAlert(blk("det_b", "MEDIUM"), "m", NOW);
        assert.equal(recordResolution("det_a", "wrong", NOW + 1000), true);
        assert.deepEqual(lines().at(-1), { detection_id: "det_a", resolved: true, outcome: "wrong", at: new Date(NOW + 1000).toISOString() });
        assert.deepEqual(unresolvedAlerts(NOW + 2000).map((a) => a.detection_id), ["det_b"]);
    });
});

test("entries older than 7 days are pruned on write; alerts older than 24h are not listed", async () => {
    await withHome(() => {
        recordAlert(blk("det_old", "HIGH"), "m", NOW - KEEP_MS - 1000);
        recordAlert(blk("det_day", "HIGH"), "m", NOW - 25 * 3600 * 1000);
        recordAlert(blk("det_new", "HIGH"), "m", NOW);
        assert.deepEqual(lines().map((x) => x.detection_id), ["det_day", "det_new"]);
        assert.deepEqual(unresolvedAlerts(NOW).map((a) => a.detection_id), ["det_new"]);
    });
});

test("fail open: an unwritable ledger returns false and never throws", async () => {
    await withHome((home) => {
        fs.writeFileSync(path.join(home, ".arkheia"), "i am a file, not a folder");
        assert.equal(recordAlert(blk("det_x", "HIGH"), "m", NOW), false);
        assert.equal(recordResolution("det_x", "fine", NOW), false);
        assert.deepEqual(unresolvedAlerts(NOW), []);
    });
});

test("nag text names other unresolved alerts, never the current one", async () => {
    await withHome(() => {
        assert.equal(nagText("det_1", NOW), "");
        recordAlert(blk("det_1", "HIGH"), "m", NOW); recordAlert(blk("det_2", "MEDIUM"), "m", NOW);
        assert.equal(nagText("det_1", NOW + 1000), " 1 earlier alert is still unresolved: det_2; check it before building on that work.");
        assert.match(nagText(undefined, NOW + 1000), /2 earlier alerts are still unresolved: det_1, det_2/);
    });
});

test("alerts CLI lists them; hook output is JSON, empty when none, throttled per id for 10 minutes", async () => {
    await withHome(async () => {
        const writes: string[] = []; const cap = (s: string) => { writes.push(s); };
        {
            assert.equal(await runAlertsCli([], cap), 0);
            assert.match(writes.pop()!, /No unresolved alerts/);
            assert.equal(await runAlertsCli(["--hook"], cap), 0);
            assert.equal(writes.length, 0, "silent when there are none");
            recordAlert(blk("det_h", "HIGH"), "m");
            assert.equal(await runAlertsCli([], cap), 0);
            assert.match(writes.pop()!, /det_h {2}HIGH {2}m/);
            assert.equal(await runAlertsCli(["--hook"], cap), 0);
            const j = JSON.parse(writes.pop()!);
            assert.equal(j.hookSpecificOutput.hookEventName, "PostToolUse");
            assert.match(j.hookSpecificOutput.additionalContext, /det_h.*unresolved/);
            assert.equal(await runAlertsCli(["--hook"], cap), 0);
            assert.equal(writes.length, 0, "same id not repeated within 10 minutes");
        }
        const t = Date.now();
        assert.equal(hookLines(t + THROTTLE_MS - 1000).length, 0);
        assert.equal(hookLines(t + THROTTLE_MS + 1000).length, 1);
        assert.ok(fs.existsSync(shownPath()));
        assert.doesNotMatch(fs.readFileSync(shownPath(), "utf8"), /resolved|model/);
    });
});
