import { CodexPatchSession, type HookEvent, type SessionStart } from "./codex-hooks.js";
import { PatchHistory, type Counts, type Measurement } from "./codex-measure.js";

export type Failure = "timeout" | "invalid-response" | "key-rejected" | "limit" | "offline" | "disabled";
export type Score = { status: "clear" | "alert"; detectionId: string }
    | { status: "unavailable"; reason: Failure };
export type Scorer = (counts: Counts) => Promise<Score>;
export type Result = { toolUseId: string } & (Score | { status: "no-definition" | "uncertain-history" });
export type Report = {
    results: Result[];
    coverage: {
        attempts: number; checked: number; failed: number; unpaired: number;
        noDefinition: number; unavailable: number; excluded: number;
    };
    reason?: string;
};

export const astraModel = "gpt-6.3-astra";
const approvedModels = new Set([astraModel, "gpt-6.2-sol"]);
export function approvedModel(model: string): boolean {
    return approvedModels.has(model);
}

/** Feed events serially. Results and coverage belong to this Stop only. */
export class CodexChecks {
    private readonly session: CodexPatchSession;
    private readonly history = new PatchHistory();
    private measurements: Measurement[] = [];
    private readonly attempts = new Map<string, Set<string>>();
    private readonly excluded = new Map<string, Set<string>>();

    constructor(private readonly start: SessionStart, private readonly score: Scorer) {
        this.session = new CodexPatchSession(start, approvedModel(start.model) ? start.model : "", (prompt, events) => {
            this.measurements = this.history.measure(prompt, events);
        });
    }

    deliveryLost(): void {
        this.session.deliveryLost();
    }

    recordToolFailure(event: Parameters<CodexPatchSession["recordToolFailure"]>[0]): void {
        this.session.recordToolFailure(event);
    }

    async accept(event: HookEvent): Promise<Report | undefined> {
        if (event.session_id !== this.start.session_id) return;
        if ((event.hook_event_name === "PreToolUse" || event.hook_event_name === "PostToolUse")
            && event.tool_name === "apply_patch" && event.agent_id === undefined) {
            const counter = event.parent_tool_use_id === undefined ? this.attempts : this.excluded;
            const ids = counter.get(event.turn_id) ?? new Set<string>();
            ids.add(event.tool_use_id);
            counter.set(event.turn_id, ids);
        }
        const turn = this.session.accept(event);
        if (!turn) return;
        const attempts = this.attempts.get(turn.turnId)?.size ?? 0;
        const excluded = this.excluded.get(turn.turnId)?.size ?? 0;
        this.attempts.delete(turn.turnId);
        this.excluded.delete(turn.turnId);
        const coverage = { attempts, checked: 0, failed: 0, unpaired: 0, noDefinition: 0, unavailable: 0, excluded };
        const results: Result[] = [];
        if (turn.status === "not-checked") {
            coverage.unavailable = attempts;
            return { results, coverage, reason: turn.reason };
        }
        coverage.failed = turn.failedEdits;
        coverage.unpaired = turn.unassessedEdits;
        for (const measurement of this.measurements.splice(0)) {
            const { toolUseId, status } = measurement;
            if (status !== "eligible") {
                if (status === "no-definition") coverage.noDefinition++;
                else coverage.unavailable++;
                results.push({ toolUseId, status });
                continue;
            }
            let score: Score;
            try {
                score = await this.score(measurement.counts);
            } catch {
                score = { status: "unavailable", reason: "offline" };
            }
            if (score.status === "unavailable") coverage.unavailable++;
            else coverage.checked++;
            results.push({ toolUseId, ...score });
        }
        return { results, coverage };
    }
}

export function describe(report: Report): string {
    const { attempts, checked, failed, unpaired, noDefinition, unavailable, excluded } = report.coverage;
    const summary = `Arkheia checked ${checked}/${attempts} dedicated edits. ${failed} failed, ${unpaired} unpaired, `
        + `${noDefinition} without eligible definitions, ${unavailable} unavailable. ${excluded} nested edits excluded.`;
    const lines = [summary];
    if (unpaired || unavailable || report.reason) lines.push("Incomplete coverage. Check hook delivery and review unassessed edits.");
    for (const result of report.results) {
        switch (result.status) {
            case "alert": lines.push(`Alert ${result.detectionId}. The patch may already have applied. Verify the definition against its caller.`); break;
            case "clear": lines.push(`No alert for edit ${result.detectionId}.`); break;
            case "uncertain-history": lines.push("Could not assess an edit because an earlier edit has no confirmed outcome."); break;
            case "unavailable": lines.push(`Could not assess an edit (${result.reason}).`); break;
        }
    }
    return lines.join("\n");
}
