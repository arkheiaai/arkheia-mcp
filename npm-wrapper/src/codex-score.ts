import { randomUUID } from "node:crypto";
import type { Score } from "./codex-checks.js";
import type { Counts } from "./codex-measure.js";
import { HOSTED_API_URL } from "./egress.js";

const invalid = { status: "unavailable", reason: "invalid-response" } as const;
const endpoint = HOSTED_API_URL + "/v1/codex/astra/check";

function validCounts({ defs_written: written, defs_unseen: unseen, unseen_imported_and_called: called }: Counts): boolean {
    return [written, unseen, called].every(Number.isInteger)
        && written >= 1 && written <= 64 && unseen <= written && called <= unseen && called >= 0;
}

export function parseScore(text: string, requestId: string): Score {
    if (Buffer.byteLength(text) > 256) return invalid;
    try {
        // Parse only a flat object of strings. Count pairs before JSON.parse
        // can silently replace duplicate keys (including escaped spellings).
        const pairs = text.match(/"(?:[^"\\]|\\.)*"\s*:/g);
        if (pairs?.length !== 3) return invalid;
        const obj = JSON.parse(text);
        if (!obj || Object.keys(obj).sort().join(",") !== "detection_id,request_id,verdict"
            || obj.request_id !== requestId || typeof obj.detection_id !== "string"
            || !/^[A-Za-z0-9_-]{1,64}$/.test(obj.detection_id)
            || (obj.verdict !== "LOW" && obj.verdict !== "MEDIUM")) return invalid;
        return { status: obj.verdict === "LOW" ? "clear" : "alert", detectionId: obj.detection_id };
    } catch {
        return invalid;
    }
}

async function readScore(response: Response, requestId: string): Promise<Score> {
    const reader = response.body?.getReader();
    try {
        if (response.status === 401 || response.status === 403) return { status: "unavailable", reason: "key-rejected" };
        if (response.status === 429) return { status: "unavailable", reason: "limit" };
        if (response.status >= 500) return { status: "unavailable", reason: "offline" };
        if (response.status !== 200 || !reader || response.headers.has("content-encoding")
            || response.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== "application/json") return invalid;
        const data = new Uint8Array(256);
        let used = 0;
        for (;;) {
            const { value, done } = await reader.read();
            if (done) break;
            if (used + value.byteLength > data.length) return invalid;
            data.set(value, used);
            used += value.byteLength;
        }
        const text = new TextDecoder("utf-8", { fatal: true }).decode(data.subarray(0, used));
        return parseScore(text, requestId);
    } finally {
        await reader?.cancel().catch(() => {});
    }
}

/** Only the session owner can supply an active consent. Recheck after every await. */
export function hostedScorer(key: string, version: string, active: AbortSignal) {
    return async (counts: Counts, deadline?: AbortSignal): Promise<Score> => {
        if (active.aborted || !key) return { status: "unavailable", reason: "disabled" };
        if (deadline?.aborted) return { status: "unavailable", reason: "timeout" };
        if (!validCounts(counts) || !/^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$/.test(version)) return invalid;
        const requestId = randomUUID();
        // Construct an allowlisted body. Never spread a caller's object into it.
        const body = JSON.stringify({
            source: "patch", origin: "missing",
            defs_written: counts.defs_written, defs_unseen: counts.defs_unseen,
            unseen_imported_and_called: counts.unseen_imported_and_called,
            client_version: version, request_id: requestId,
        });
        if (Buffer.byteLength(body) > 512) return invalid;
        const timeout = AbortSignal.timeout(5000);
        let result: Score;
        try {
            const response = await fetch(endpoint, {
                method: "POST", redirect: "error", credentials: "omit", cache: "no-store",
                headers: { "Content-Type": "application/json", "Accept-Encoding": "identity", "X-Arkheia-Key": key },
                body, signal: AbortSignal.any(deadline ? [active, timeout, deadline] : [active, timeout]),
            });
            result = await readScore(response, requestId);
        } catch {
            result = { status: "unavailable", reason: "offline" };
        }
        if (active.aborted) return { status: "unavailable", reason: "disabled" };
        if (timeout.aborted || deadline?.aborted) return { status: "unavailable", reason: "timeout" };
        return result;
    };
}
