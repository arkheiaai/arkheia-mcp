import assert from "node:assert/strict";
import { test } from "node:test";
import { observeAppliedPatch } from "../src/codex-patch.js";

const patch = (...lines: string[]) => ["*** Begin Patch", ...lines, "*** End Patch"].join("\n");
const success = (...affected: string[]) => [
    "Exit code: 0", "Wall time: 0.1 seconds", "Output:",
    "Success. Updated the following files:", ...affected, "",
].join("\n");

test("extracts a mixed edit in patch order despite the status-grouped summary", () => {
    const input = patch(
        "*** Update File: ops.py", "@@ def main():", "-def old():", "     pass", "+def first():",
        "@@", "+    return 3", "*** End of File", "",
        "*** Add File: module with spaces.py", "+def second():", "+    pass",
        "*** Add File: docs.md", "+def prose_is_outside_scope():",
        "*** Delete File: stale.py",
    );
    assert.deepEqual(observeAppliedPatch(input, success(
        "A module with spaces.py", "A docs.md", "M ops.py", "D stale.py",
    )), {
        environmentId: undefined,
        shown: ["def old():", "    pass"],
        addedPython: ["def first():", "    return 3", "def second():", "    pass"],
    });
});

test("preserves context, recognizes a move and keeps environment identity for the caller", () => {
    const input = patch(
        "*** Environment ID: local", "*** Update File: old.txt", "*** Move to: new.py",
        "@@", " *** Update File: this is literal context", "", "+def moved():  ",
        "*** Update File: note.py", "*** Move to: note.txt", "+def skip():",
    ).replace(/\n/g, "\r\n");
    assert.deepEqual(observeAppliedPatch(`<<'EOF'\n${input}\nEOF`, success("M old.txt", "M note.py")), {
        environmentId: "local",
        shown: ["*** Update File: this is literal context", ""],
        addedPython: ["def moved():  "],
    });
    assert.equal(observeAppliedPatch(input, success("M new.py", "M note.txt")), undefined);
});

test("accepts an observed write with no Python additions", () => {
    assert.deepEqual(observeAppliedPatch(patch("*** Add File: empty.py", "*** Delete File: gone.py"),
        success("A empty.py", "D gone.py"))?.addedPython, []);
});

test("withholds malformed patches and incomplete, failed or conflicting results", () => {
    const input = patch("*** Add File: one.py", "+def one():", "*** Update File: two.py", "-old", "+new");
    const response = success("A one.py", "M two.py");
    for (const invalidResponse of [
        null, { output: response }, success("A one.py"), success("A one.py", "M other.py"),
        success("M two.py", "A one.py"), `${response}extra`,
        response.replace("Exit code: 0", "Exit code: 1"),
        response.replace("Output:", "Total output lines: 200\nOutput:"),
    ]) {
        assert.equal(observeAppliedPatch(input, invalidResponse), undefined);
    }
    for (const invalidPatch of [
        input.replace("*** End Patch", ""),
        input.replace("+def one():", "unprefixed"),
        input.replace("-old\n+new", "@@\n*** End of File"),
        input.replace("-old\n+new", "-old\n*** End of File\n+new"),
        input.replace("-old\n+new", "@@\n@@\n+new"),
    ]) {
        assert.equal(observeAppliedPatch(invalidPatch, response), undefined);
    }
    assert.ok(observeAppliedPatch(input, response));
});
