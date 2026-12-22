// Dedicated apply_patch hook text from the rust-v0.178.0 CLI release. This module only
// corroborates an already-paired completion. It never applies or reads a patch.
type Hunk = {
    status: "A" | "M" | "D";
    path: string;
    destination?: string;
    shown: string[];
    added: string[];
};

export type PatchObservation = {
    environmentId?: string;
    shown: string[];
    addedPython: string[];
};

// Match Rust's Unicode White_Space trimming for parser markers.
const trim = (line: string) => line.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");
const trimEnd = (line: string) => line.replace(/\p{White_Space}+$/u, "");
const validPath = (path: string) => path.length > 0 && !/[\x00\r\n]/.test(path);
const headers = [
    ["*** Add File: ", "A"],
    ["*** Update File: ", "M"],
    ["*** Delete File: ", "D"],
] as const;

function parsePatch(command: string): { environmentId?: string; hunks: Hunk[] } | undefined {
    let lines = trim(command).split(/\r?\n/);
    const first = lines[0];
    if (["<<EOF", "<<'EOF'", '<<"EOF"'].includes(first) && lines.at(-1)?.endsWith("EOF")) {
        lines = lines.slice(1, -1);
    }
    if (lines.length < 3 || trim(lines[0]) !== "*** Begin Patch" || trim(lines.at(-1)!) !== "*** End Patch") {
        return undefined;
    }

    let environmentId: string | undefined;
    const hunks: Hunk[] = [];
    let hunk: Hunk | undefined;
    // An update can start with an implicit chunk. Each explicit chunk needs a line.
    let chunk: "none" | "empty" | "lines" | "eof" = "none";
    for (const line of lines.slice(1, -1)) {
        // Indented markers inside an update are literal context lines.
        const marker = hunk?.status === "M" ? trimEnd(line) : trim(line);
        const header = headers.find(([prefix]) => marker.startsWith(prefix));
        if (header) {
            if (hunk?.status === "M" && (chunk === "none" || chunk === "empty")) return undefined;
            const [prefix, status] = header;
            const path = marker.slice(prefix.length);
            if (!validPath(path)) return undefined;
            hunk = { status, path, shown: [], added: [] };
            hunks.push(hunk);
            chunk = "none";
            continue;
        }
        if (!hunk) {
            const prefix = "*** Environment ID: ";
            if (environmentId !== undefined || !marker.startsWith(prefix)) return undefined;
            environmentId = trim(marker.slice(prefix.length));
            if (!environmentId) return undefined;
            continue;
        }

        switch (hunk.status) {
            case "A":
                if (!line.startsWith("+")) return undefined;
                hunk.added.push(line.slice(1));
                break;
            case "D":
                return undefined;
            case "M": {
                const move = "*** Move to: ";
                if (chunk === "none" && hunk.destination === undefined && marker.startsWith(move)) {
                    hunk.destination = marker.slice(move.length);
                    if (!validPath(hunk.destination)) return undefined;
                    break;
                }
                if (marker === "@@" || marker.startsWith("@@ ")) {
                    if (chunk === "empty") return undefined;
                    chunk = "empty";
                    break;
                }
                if (chunk === "eof" && !marker) break;
                if (chunk === "eof") return undefined;
                if (marker === "*** End of File" && chunk === "lines") {
                    chunk = "eof";
                    break;
                }
                if (line.startsWith("+")) hunk.added.push(line.slice(1));
                else if (!line || line.startsWith(" ") || line.startsWith("-")) hunk.shown.push(line.slice(1));
                else return undefined;
                chunk = "lines";
                break;
            }
        }
    }
    if (!hunk || (hunk.status === "M" && (chunk === "none" || chunk === "empty"))) return undefined;
    return { environmentId, hunks };
}

export function observeAppliedPatch(command: string, toolResponse: unknown): PatchObservation | undefined {
    if (typeof toolResponse !== "string") return undefined;
    const [exit, time, output, summary, ...affected] = toolResponse.replace(/\n$/, "").split("\n");
    if (exit !== "Exit code: 0" || !/^Wall time: \d+(?:\.\d)? seconds$/.test(time)
        || output !== "Output:" || summary !== "Success. Updated the following files:") return undefined;

    const patch = parsePatch(command);
    if (!patch || affected.length !== patch.hunks.length) return undefined;
    // The native summary groups paths by status and preserves order within each group.
    // For a move it shows the original path, while new lines belong to the destination.
    const expected = ["A", "M", "D"].flatMap(status => patch.hunks
        .filter(hunk => hunk.status === status)
        .map(hunk => `${status} ${hunk.path}`));
    if (expected.some((line, index) => line !== affected[index])) return undefined;

    return {
        environmentId: patch.environmentId,
        shown: patch.hunks.flatMap(hunk => hunk.shown),
        addedPython: patch.hunks.flatMap(hunk => (hunk.destination ?? hunk.path).endsWith(".py") ? hunk.added : []),
    };
}
