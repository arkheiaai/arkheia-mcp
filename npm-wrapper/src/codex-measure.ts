import type { Observation } from "./codex-hooks.js";
import { standardModules } from "./codex-stdlib.js";

export type Counts = {
    defs_written: number;
    defs_unseen: number;
    unseen_imported_and_called: number;
};

export type Measurement = { toolUseId: string } & (
    | { status: "eligible"; counts: Counts }
    | { status: "no-definition" | "uncertain-history" }
);

// Python Unicode word, whitespace, digit and beginning-of-line semantics differ
// from JavaScript's \w, \s, \d and multiline ^. Names themselves are ASCII.
const word = String.raw`\p{L}\p{N}_`;
const space = String.raw`[\p{White_Space}\x1c-\x1f]`;
const boundary = `(?<![${word}])`;
const modules = `[${word}.]+`;
const identifier = `[${word}]+`;
const alias = `(?:${space}+as${space}+${identifier})?`;

function bindings(text: string): Map<string, string> {
    const bound = new Map<string, string>();
    const prefix = String.raw`(?:^|(?<=\n))${space}*(?:\p{Nd}+[:-])?${space}*(?:[${word}./-]+:\p{Nd}+:)?${space}*`;
    const direct = new RegExp(`${prefix}import${space}+(${modules})(?:${space}+as${space}+(${identifier}))?`, "gu");
    for (const [, module, as] of text.matchAll(direct)) {
        const parts = module.split(".");
        bound.set(as || parts.at(-1)!, parts[0]);
        if (!as) bound.set(parts[0], parts[0]);
    }
    const from = new RegExp(String.raw`${boundary}from${space}+(${modules})${space}+import${space}+\(?([${word} ,]+${alias})`, "gu");
    for (const [, module, parts] of text.matchAll(from)) {
        for (const part of parts.split(",")) {
            const names = part.split(/[\p{White_Space}\x1c-\x1f]+/u).filter(Boolean);
            if (names.length) bound.set(names.at(-1)!, module.split(".")[0]);
        }
    }
    return bound;
}

function importedAndCalled(name: string, text: string, bound: Map<string, string>): boolean {
    // Only the ASCII definition capture below can supply a dynamic name.
    const call = String.raw`${name}${space}*\(`;
    const left = "(?<![A-Za-z0-9_.])";
    if (new RegExp(`${left}${call}`, "u").test(text)) {
        const previous = (item: string) => `(?:${item}${alias}${space}*,${space}*)*`;
        const from = String.raw`from${space}+${modules}${space}+import${space}+\(?${space}*${previous(identifier)}`;
        const plain = `import${space}+${previous(modules)}`;
        if (new RegExp(`${boundary}(?:${from}|${plain})${name}(?![A-Za-z0-9_.])`, "u").test(text)) return true;
    }
    const qualified = new RegExp(String.raw`${left}(${identifier})\.${call}`, "gu");
    for (const [, qualifier] of text.matchAll(qualified)) {
        const root = bound.get(qualifier);
        if (root !== undefined && !standardModules.has(root) && !standardModules.has(qualifier)) return true;
    }
    return false;
}

function remember(shown: Set<string>, text: string): void {
    for (const line of text.split(/\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/u)) {
        const normalized = line.replace(/[\p{White_Space}\x1c-\x1f]+/gu, " ");
        for (const [, name] of normalized.matchAll(/def (?=([A-Za-z_][A-Za-z0-9_]*)(?![\p{L}\p{N}_]))/gu)) {
            shown.add(name);
        }
    }
}

/** One local session. Only confirmed observations may establish shown history. */
export class PatchHistory {
    private readonly shown = new Set<string>();
    private readonly uncertain = new Set<string>();
    private unknownInput = false;

    measure(prompt: string, events: Observation[]): Measurement[] {
        const measurements: Measurement[] = [];
        const outputs: string[] = [];
        const carry: string[] = [];
        remember(this.shown, prompt);
        for (const event of events) {
            if (event.kind === "output") {
                remember(this.shown, event.text);
                outputs.push(event.text);
            } else if (event.kind === "uncertain") {
                // A lost success callback is indistinguishable from an edit failure.
                // Veto dependent checks without treating proposed text as shown.
                if (!event.command) this.unknownInput = true;
                for (const token of event.command?.match(/[A-Za-z_][A-Za-z0-9_]*/g) ?? []) this.uncertain.add(token);
            } else {
                const { toolUseId, patch } = event;
                remember(this.shown, patch.shown.join("\n"));
                const code = patch.addedPython.join("\n");
                carry.push(code);
                const names = new Set<string>();
                for (const [, name] of code.matchAll(/(?:^|\n)[ \t]*(?:async[ \t]+)?def[ \t]+([A-Za-z_][A-Za-z0-9_]*)/g)) {
                    if (!name.startsWith("test_")) names.add(name);
                }
                if (!names.size) {
                    measurements.push({ toolUseId, status: "no-definition" });
                    continue;
                }
                const unseen = [...names].filter(name => !this.shown.has(name));
                if (unseen.some(name => this.unknownInput || this.uncertain.has(name))) {
                    measurements.push({ toolUseId, status: "uncertain-history" });
                    continue;
                }
                const text = outputs.join("\n");
                const bound = bindings(text);
                const called = unseen.filter(name => importedAndCalled(name, text, bound));
                measurements.push({ toolUseId, status: "eligible", counts: {
                    defs_written: Math.min(64, names.size),
                    defs_unseen: Math.min(64, unseen.length),
                    unseen_imported_and_called: Math.min(64, called.length),
                } });
            }
        }
        for (const code of carry) remember(this.shown, code);
        return measurements;
    }
}
