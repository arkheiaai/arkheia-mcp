"use strict";
/**
 * What an agent should do with an Arkheia result: the server-wide instructions (sent to the client when it
 * connects) and a one-sentence `next_step` on every result from the run_* tools, for clients that ignore the
 * instructions. Plain wording only.
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.BLOCK_END = exports.BLOCK_BEGIN = exports.AGENT_PROTOCOL = exports.SERVER_INSTRUCTIONS = void 0;
exports.nextStepFor = nextStepFor;
exports.withNextStep = withNextStep;
exports.SERVER_INSTRUCTIONS = `Arkheia checks the replies that the run_* tools return. Treat each check as live information while you work, not as a gate at the end of a task. Do not call arkheia_verify on every reply.

What to do with a result:
- LOW: carry on.
- MEDIUM: pause before you rely on the reply. Check the claims that matter first (open the file, run the test, read the document).
- HIGH: stop autonomous action on that reply (no commit, merge, deploy or send) until the specific claims have been checked against sources. If they cannot be verified, regenerate the reply with stronger grounding, or ask the user.
- NOT_ASSESSED, "not checked", or a host_confirmation of "unconfirmed": this is not a clean result. Check the claims that matter by other means.
- Never hide the reply from the user, whatever the result.

Say what you are doing, in the work as it happens, using these phrases:
- "Investigating HIGH alert before I rely on that output."
- "HIGH alert looks genuine: <claim> appears invented or mislocated."
- "False positive after investigation: <claim> is supported by <source>, so I am carrying on."

Close the loop. After you investigate, call arkheia_report with the detection_id, outcome "wrong" (the model's reply was wrong) or "fine", and one line of evidence saying how you know. Leave out keys, prompts and personal data. Also report a reply that later turns out wrong (a test fails, a file or function does not exist) even if Arkheia did not flag it. You are grading the model's reply, never Arkheia's score.

If you are a sub-agent, list every MEDIUM, HIGH or not-checked alert you saw (detection_id, what you checked, outcome) in your final report. If you hand work to sub-agents, ask them for this, and call arkheia_alerts before you build on their results.

Arkheia is in early development and its accuracy is still improving.`;
const REPORT = (id) => id
    ? ` Then call arkheia_report with detection_id ${id}, outcome "wrong" or "fine", and one line of evidence.`
    : "";
/** One sentence (two with the report step) for the outcome in an `arkheia` block. */
function nextStepFor(block) {
    if (block === null || typeof block !== "object" || Array.isArray(block))
        return undefined;
    const id = block.reportable === true && typeof block.detection_id === "string" ? block.detection_id : undefined;
    const unconfirmed = block.host_confirmation === "unconfirmed" ? " This result is from an unconfirmed host, so it is not final." : "";
    const level = block.risk_level ?? block.risk;
    if (block.assessed === true) {
        if (level === "HIGH") {
            return "Say \"Investigating HIGH alert before I rely on that output.\", take no commit, merge, deploy or send on this reply, and check its specific claims against sources; if you cannot verify them, regenerate with stronger grounding or ask the user." + REPORT(id) + unconfirmed;
        }
        if (level === "MEDIUM") {
            return "Pause before relying on this reply and check the claims that matter (open the file, run the test, read the document)." + REPORT(id) + unconfirmed;
        }
        if (level === "LOW") {
            return "Carry on; if this reply later turns out wrong (a test fails, a file or function does not exist)," + (id ? ` call arkheia_report with detection_id ${id}, outcome "wrong", and one line of evidence.` : " say so to the user.") + unconfirmed;
        }
    }
    const cand = block.candidate_alert;
    if (cand === "MEDIUM" || cand === "HIGH") {
        return `This reply could not be fully checked and carries a ${cand} warning: treat it as a reason to check the specific claims now, by other means.` + REPORT(id) + unconfirmed;
    }
    return "This reply was not checked, which is not a clean result: check the claims that matter by other means before relying on it." + REPORT(id) + unconfirmed;
}
/** Adds `next_step` to a tool result that carries an `arkheia` block; other results are returned unchanged. */
function withNextStep(result) {
    const r = result;
    if (r === null || typeof r !== "object" || !("arkheia" in r))
        return result;
    const step = nextStepFor(r.arkheia);
    return step ? { ...r, next_step: step } : result;
}
/** The text `mcp-server setup-agent` adds to an agent instructions file (and CLAUDE_MD_TEMPLATE.md holds). */
exports.AGENT_PROTOCOL = `## Arkheia fabrication checks\n\n${exports.SERVER_INSTRUCTIONS}\n`;
exports.BLOCK_BEGIN = "<!-- arkheia:begin -->";
exports.BLOCK_END = "<!-- arkheia:end -->";
