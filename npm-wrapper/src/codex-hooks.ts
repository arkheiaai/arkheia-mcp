import { isDeepStrictEqual } from "node:util";
import { observeAppliedPatch, type PatchObservation } from "./codex-patch.js";

export type SessionStart = {
    session_id: string;
    model: string;
    source: string;
    agent_id?: string;
};

type TurnEvent = {
    session_id: string;
    turn_id: string;
    model: string;
    agent_id?: string;
};

type ToolIdentity = TurnEvent & {
    tool_use_id: string;
    parent_tool_use_id?: string;
    tool_name: string;
};

type ToolPre = ToolIdentity & { hook_event_name: "PreToolUse"; tool_input: unknown };
type ToolPost = ToolIdentity & { hook_event_name: "PostToolUse"; tool_input: unknown; tool_response: unknown };

export type HookEvent = ToolPre | ToolPost
    | (TurnEvent & { hook_event_name: "UserPromptSubmit"; prompt: string })
    | (TurnEvent & { hook_event_name: "Stop" | "SubagentStart" | "SubagentStop" })
    | { session_id: string; hook_event_name: "PreCompact" | "Interrupt" | "SessionEnd" };

type CallKey = Pick<ToolIdentity, "tool_name" | "parent_tool_use_id">;
type Completion = { order: number } & ({ kind: "failure" } | { kind: "post"; response: unknown });
type Call = CallKey & { input: unknown; order: number; completion?: Completion };

type Turn = {
    id: string;
    prompt: string;
    calls: Map<string, Call>;
    order: number;
    hasSubagent: boolean;
};

type Unavailable = "session-unavailable" | "delivery-loss" | "incomplete-history";
type NotChecked = Unavailable | "subagent-activity"
    | "unpaired-tool" | "tool-order" | "unsupported-tool" | "unverified-patch";

export type CodexPatchTurn = { turnId: string } & (
    { status: "not-checked"; reason: NotChecked }
    | {
        status: "observed";
        patches: Array<{ toolUseId: string; patch: PatchObservation }>;
        failedEdits: number;
        unassessedEdits: number;
    }
);

function command(input: unknown): string | undefined {
    if (input && typeof input === "object" && "command" in input && typeof input.command === "string") {
        return input.command;
    }
}

function sameTool(left: CallKey, right: CallKey): boolean {
    return left.tool_name === right.tool_name && left.parent_tool_use_id === right.parent_tool_use_id;
}

function notChecked(turnId: string, reason: NotChecked): CodexPatchTurn {
    return { turnId, status: "not-checked", reason };
}

function appliedPatch(call: Call, response: unknown): PatchObservation | undefined {
    const applied = command(call.input);
    const patch = applied === undefined ? undefined : observeAppliedPatch(applied, response);
    if (patch?.environmentId === undefined) return patch;
}

export type Observation =
    | { kind: "output"; text: string }
    | { kind: "uncertain"; command?: string }
    | { kind: "write"; toolUseId: string; patch: PatchObservation };

type Observer = (prompt: string, observations: Observation[]) => void;

function finishTurn(turn: Turn, observe?: Observer): CodexPatchTurn {
    const observations: Observation[] = [];
    if (turn.hasSubagent) return notChecked(turn.id, "subagent-activity");

    const children = new Map<string, Completion>();
    for (const child of turn.calls.values()) {
        const { parent_tool_use_id: parentId, tool_name: tool, order, completion } = child;
        if (parentId === undefined) continue;
        const parent = turn.calls.get(parentId);
        if (tool !== "apply_patch" || parent?.tool_name !== "Bash"
            || parent.parent_tool_use_id !== undefined || parent.order >= order || children.has(parentId)) {
            return notChecked(turn.id, "tool-order");
        }

        if (!completion) return notChecked(turn.id, "unpaired-tool");
        if (parent.completion && (parent.completion.order <= completion.order
            || (parent.completion.kind === "failure" && completion.kind === "post"))) {
            return notChecked(turn.id, "tool-order");
        }
        if (completion.kind === "post" && !appliedPatch(child, completion.response)) {
            return notChecked(turn.id, "unverified-patch");
        }
        children.set(parentId, completion);
    }

    const patches = [];
    let failedEdits = 0;
    let unassessedEdits = 0;
    let lastCompletion = 0;
    for (const [id, call] of turn.calls) {
        if (call.parent_tool_use_id !== undefined) continue;
        if (call.order <= lastCompletion) return notChecked(turn.id, "tool-order");

        const completion = call.completion;
        if (!completion) {
            if (call.tool_name === "apply_patch") {
                // The pinned hook cannot distinguish a failed edit from a missing success callback.
                // Keep the edit in coverage without using its input as evidence of shown lines.
                observations.push({ kind: "uncertain", command: command(call.input) });
                unassessedEdits++;
                continue;
            }
            // The pinned shell interceptor omits the Bash post when its distinct child succeeds.
            const child = children.get(id);
            if (child?.kind !== "post") return notChecked(turn.id, "unpaired-tool");
            lastCompletion = child.order;
            continue;
        }

        lastCompletion = completion.order;
        if (call.tool_name === "Bash") {
            if (completion.kind === "post" && !children.has(id)) {
                if (typeof completion.response !== "string") return notChecked(turn.id, "unsupported-tool");
                observations.push({ kind: "output", text: completion.response });
            }
            continue;
        }
        if (call.tool_name !== "apply_patch") return notChecked(turn.id, "unsupported-tool");
        if (completion.kind === "failure") {
            failedEdits++;
            continue;
        }
        const patch = appliedPatch(call, completion.response);
        if (!patch || typeof completion.response !== "string") return notChecked(turn.id, "unverified-patch");
        patches.push({ toolUseId: id, patch });
        observations.push({ kind: "write", toolUseId: id, patch });
        observations.push({ kind: "output", text: completion.response });
    }
    // Do not expose any candidate before checking the entire turn.
    observe?.(turn.prompt, observations);
    return { turnId: turn.id, status: "observed", patches, failedEdits, unassessedEdits };
}

/** In-memory state for one verified local hook stream. The caller owns trust and delivery. */
export class CodexPatchSession {
    private readonly sessionId: string;
    private readonly model: string;
    private readonly closedTurns = new Set<string>();
    private turn?: Turn;
    private unavailable?: Unavailable;

    constructor(start: SessionStart, approvedModel: string, private readonly observe?: Observer) {
        this.sessionId = start.session_id;
        this.model = start.model;
        if (!start.session_id || !approvedModel || start.model !== approvedModel
            || start.source !== "startup" || start.agent_id !== undefined) {
            this.suspend("session-unavailable");
        }
    }

    /** Called on explicit loss reported by the local delivery layer. */
    deliveryLost(): void {
        this.suspend("delivery-loss");
    }

    accept(event: HookEvent): CodexPatchTurn | undefined {
        if (event.session_id !== this.sessionId) return;
        if (event.hook_event_name === "PreCompact" || event.hook_event_name === "Interrupt"
            || event.hook_event_name === "SessionEnd" || !("turn_id" in event)) {
            this.suspend("session-unavailable");
            return;
        }
        if (event.agent_id !== undefined || event.hook_event_name === "SubagentStart" || event.hook_event_name === "SubagentStop") {
            if (this.turn?.id === event.turn_id) this.turn.hasSubagent = true;
            else this.deliveryLost();
            return;
        }

        if (event.model !== this.model || !event.turn_id) this.suspend("session-unavailable");
        if (event.hook_event_name === "Stop") {
            if (this.closedTurns.has(event.turn_id)) return;
            this.closedTurns.add(event.turn_id);
        }
        if (this.unavailable) {
            if (event.hook_event_name === "Stop") return notChecked(event.turn_id, this.unavailable);
            return;
        }

        if (event.hook_event_name === "UserPromptSubmit") {
            if (!this.turn && !this.closedTurns.has(event.turn_id)) {
                this.turn = { id: event.turn_id, prompt: event.prompt, calls: new Map(), order: 0, hasSubagent: false };
            } else if (this.turn?.id !== event.turn_id || this.turn.prompt !== event.prompt) {
                this.deliveryLost();
            }
            return;
        }

        if (!this.turn || this.turn.id !== event.turn_id) {
            this.deliveryLost();
            if (event.hook_event_name === "Stop") return notChecked(event.turn_id, "delivery-loss");
            return;
        }

        switch (event.hook_event_name) {
            case "PreToolUse":
                this.recordPre(event, this.turn);
                break;
            case "PostToolUse":
                this.recordPost(event, this.turn);
                break;
            case "Stop": {
                const turn = this.turn;
                this.turn = undefined;
                const result = finishTurn(turn, this.observe);
                // Turn-level failures can invalidate history beyond one edit.
                if (result.status === "not-checked") this.suspend("incomplete-history");
                return result;
            }
            default:
                this.deliveryLost();
        }
    }

    /** A separately authenticated tool failure. Native pre-only delivery supplies no such evidence. */
    recordToolFailure(event: ToolIdentity & { outcome: "failed" }): void {
        if (event.session_id !== this.sessionId || this.unavailable) return;
        const turn = this.turn;
        if (event.outcome !== "failed" || !turn || turn.id !== event.turn_id || event.model !== this.model) {
            return this.deliveryLost();
        }
        if (event.agent_id !== undefined) {
            turn.hasSubagent = true;
            return;
        }
        const call = turn.calls.get(event.tool_use_id);
        if (!call || !sameTool(call, event) || call.completion?.kind === "post") return this.deliveryLost();
        call.completion ??= { kind: "failure", order: ++turn.order };
    }

    private suspend(reason: Unavailable): void {
        this.unavailable ??= reason;
        this.turn = undefined;
    }

    private recordPre(event: ToolPre, turn: Turn): void {
        if (!event.tool_use_id || !event.tool_name) return this.deliveryLost();
        const call = turn.calls.get(event.tool_use_id);
        if (!call) {
            turn.calls.set(event.tool_use_id, {
                tool_name: event.tool_name, parent_tool_use_id: event.parent_tool_use_id,
                input: event.tool_input, order: ++turn.order,
            });
        } else if (!sameTool(call, event) || !isDeepStrictEqual(call.input, event.tool_input)) {
            this.deliveryLost();
        }
    }

    private recordPost(event: ToolPost, turn: Turn): void {
        const call = turn.calls.get(event.tool_use_id);
        if (!call || !sameTool(call, event) || !isDeepStrictEqual(call.input, event.tool_input)) {
            return this.deliveryLost();
        }
        if (!call.completion) {
            call.completion = { kind: "post", response: event.tool_response, order: ++turn.order };
        } else if (call.completion.kind !== "post" || !isDeepStrictEqual(call.completion.response, event.tool_response)) {
            this.deliveryLost();
        }
    }
}
