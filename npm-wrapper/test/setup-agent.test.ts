// `mcp-server setup-agent`: opt-in, shows first, asks, marked block, idempotent, keeps a backup.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { AGENT_PROTOCOL, BLOCK_BEGIN, BLOCK_END } from '../src/guidance.js';
import { applyBlock, runSetupAgent } from '../src/setup-agent.js';

const dir = () => fs.mkdtempSync(path.join(os.tmpdir(), "ark-sa-"));
const yes = async () => true, no = async () => false;

test("the shipped templates hold exactly the protocol, and no longer say to verify every response", () => {
    for (const f of ["../../CLAUDE_MD_TEMPLATE.md", "../../../CLAUDE_MD_TEMPLATE.md"]) {
        const t = fs.readFileSync(path.join(__dirname, f), "utf8");
        assert.equal(t, AGENT_PROTOCOL);
        assert.doesNotMatch(t, /EVERY model response/);
    }
});

test("--print shows the block and writes nothing", async () => {
    const d = dir(); fs.writeFileSync(path.join(d, "CLAUDE.md"), "mine\n");
    assert.equal(await runSetupAgent(["--print"], { cwd: d, ask: yes }), 0);
    assert.equal(fs.readFileSync(path.join(d, "CLAUDE.md"), "utf8"), "mine\n");
    assert.deepEqual(fs.readdirSync(d), ["CLAUDE.md"]);
});

test("refuses without consent: answer no, and no tty input, leave everything untouched", async () => {
    const d = dir(); fs.writeFileSync(path.join(d, "CLAUDE.md"), "mine\n");
    assert.equal(await runSetupAgent([], { cwd: d, ask: no }), 1);
    assert.equal(fs.readFileSync(path.join(d, "CLAUDE.md"), "utf8"), "mine\n");
    assert.deepEqual(fs.readdirSync(d), ["CLAUDE.md"]);
});

test("adds a marked block, keeps other content and a .bak, and is idempotent", async () => {
    const d = dir(); const f = path.join(d, "CLAUDE.md");
    fs.writeFileSync(f, "# My rules\n\nBe kind.\n");
    assert.equal(await runSetupAgent([], { cwd: d, ask: yes }), 0);
    const once = fs.readFileSync(f, "utf8");
    assert.ok(once.startsWith("# My rules\n\nBe kind.\n"));
    assert.ok(once.includes(BLOCK_BEGIN) && once.includes(BLOCK_END) && once.includes("Investigating HIGH alert"));
    assert.equal(fs.readFileSync(f + ".bak", "utf8"), "# My rules\n\nBe kind.\n");
    assert.equal(await runSetupAgent(["--yes"], { cwd: d }), 0);
    assert.equal(fs.readFileSync(f, "utf8"), once);
    assert.equal(once.split(BLOCK_BEGIN).length, 2);
});

test("replaces an old block in place and preserves text before and after it", async () => {
    const d = dir(); const f = path.join(d, "AGENTS.md");
    fs.writeFileSync(f, `top\n\n${BLOCK_BEGIN}\nold text\n${BLOCK_END}\n\nbottom\n`);
    assert.equal(await runSetupAgent(["--yes"], { cwd: d }), 0);
    const t = fs.readFileSync(f, "utf8");
    assert.ok(t.startsWith("top\n\n") && t.endsWith("\n\nbottom\n") && !t.includes("old text") && t.includes("Close the loop"));
});

test("default file: CLAUDE.md if present, else AGENTS.md (created); GEMINI.md accepted; other names refused", async () => {
    let d = dir(); await runSetupAgent(["--yes"], { cwd: d });
    assert.deepEqual(fs.readdirSync(d), ["AGENTS.md"]);
    d = dir(); fs.writeFileSync(path.join(d, "CLAUDE.md"), ""); fs.writeFileSync(path.join(d, "AGENTS.md"), "a\n");
    await runSetupAgent(["--yes"], { cwd: d });
    assert.equal(fs.readFileSync(path.join(d, "AGENTS.md"), "utf8"), "a\n");
    assert.ok(fs.readFileSync(path.join(d, "CLAUDE.md"), "utf8").includes(BLOCK_BEGIN));
    d = dir(); assert.equal(await runSetupAgent(["--yes", "--file", "GEMINI.md"], { cwd: d }), 0);
    assert.ok(fs.existsSync(path.join(d, "GEMINI.md")));
    assert.equal(await runSetupAgent(["--yes", "--file", ".bashrc"], { cwd: d }), 2);
    assert.ok(!fs.existsSync(path.join(d, ".bashrc")));
});

test("applyBlock is stable when applied twice", () => {
    const a = applyBlock("x\n"); assert.equal(applyBlock(a), a);
});

test("the package's postinstall script still changes nothing", () => {
    const s = fs.readFileSync(path.join(__dirname, "..", "..", "scripts", "setup.js"), "utf8");
    assert.doesNotMatch(s, /writeFileSync|appendFileSync|copyFileSync|mkdirSync/);
});
