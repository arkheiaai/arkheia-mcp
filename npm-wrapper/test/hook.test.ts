// setup-agent --hook: consent-gated, merge-safe, idempotent.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { applyHook, runSetupAgent, HOOK_COMMAND } from '../src/setup-agent.js';

const dir = () => fs.mkdtempSync(path.join(os.tmpdir(), "ark-hk-"));
const yes = async () => true, no = async () => false;

test("installs the hook, keeps other settings and hooks, keeps a .bak, and is idempotent", async () => {
    const d = dir(); const f = path.join(d, ".claude", "settings.json");
    fs.mkdirSync(path.dirname(f));
    const original = { model: "x", hooks: { PostToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: "echo mine" }] }], Stop: [{ hooks: [{ type: "command", command: "echo stop" }] }] } };
    fs.writeFileSync(f, JSON.stringify(original));
    assert.equal(await runSetupAgent(["--hook"], { cwd: d, ask: yes }), 0);
    const j = JSON.parse(fs.readFileSync(f, "utf8"));
    assert.equal(j.model, "x"); assert.deepEqual(j.hooks.Stop, original.hooks.Stop);
    assert.deepEqual(j.hooks.PostToolUse[0], original.hooks.PostToolUse[0]);
    assert.equal(j.hooks.PostToolUse.length, 2);
    assert.equal(j.hooks.PostToolUse[1].hooks[0].command, HOOK_COMMAND);
    assert.deepEqual(JSON.parse(fs.readFileSync(f + ".bak", "utf8")), original);
    const once = fs.readFileSync(f, "utf8");
    assert.equal(await runSetupAgent(["--hook", "--yes"], { cwd: d }), 0);
    assert.equal(fs.readFileSync(f, "utf8"), once);
});

test("creates the settings file when absent; refuses without consent; --print writes nothing; bad JSON untouched", async () => {
    let d = dir();
    assert.equal(await runSetupAgent(["--hook"], { cwd: d, ask: no }), 1);
    assert.ok(!fs.existsSync(path.join(d, ".claude")));
    assert.equal(await runSetupAgent(["--hook", "--print"], { cwd: d, ask: yes }), 0);
    assert.ok(!fs.existsSync(path.join(d, ".claude")));
    assert.equal(await runSetupAgent(["--hook", "--yes"], { cwd: d }), 0);
    assert.ok(fs.existsSync(path.join(d, ".claude", "settings.json")));
    d = dir(); fs.mkdirSync(path.join(d, ".claude")); fs.writeFileSync(path.join(d, ".claude", "settings.json"), "{ nope");
    assert.equal(await runSetupAgent(["--hook", "--yes"], { cwd: d }), 1);
    assert.equal(fs.readFileSync(path.join(d, ".claude", "settings.json"), "utf8"), "{ nope");
});

test("--user targets ~/.claude/settings.json; --user alone is refused", async () => {
    const home = dir(); const saved = process.env.HOME; process.env.HOME = home;
    try {
        assert.equal(await runSetupAgent(["--hook", "--user", "--yes"], { cwd: dir() }), 0);
        assert.ok(fs.existsSync(path.join(home, ".claude", "settings.json")));
        assert.equal(await runSetupAgent(["--user", "--yes"], { cwd: dir() }), 2);
    } finally { process.env.HOME = saved; }
});

test("applyHook leaves unrelated shapes alone", () => {
    const a = applyHook({}); assert.equal(applyHook(a), a);
    assert.equal(applyHook({ hooks: { PostToolUse: "weird" } }).hooks.PostToolUse.length, 1);
});
