// Server instructions and the per-result next_step.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SERVER_INSTRUCTIONS, nextStepFor, withNextStep } from '../src/guidance.js';

const base = { assessed: true, reportable: true, report_with: "arkheia_report", detection_id: "det_abc123" };

test("instructions: required phrases, no verify-everything rule, within length", () => {
    for (const p of ["Investigating HIGH alert before I rely on that output.", "HIGH alert looks genuine: <claim> appears invented or mislocated.",
        "False positive after investigation: <claim> is supported by <source>, so I am carrying on.", "arkheia_report", "detection_id", "early development",
        "not as a gate at the end", "Never hide the reply"]) assert.ok(SERVER_INSTRUCTIONS.toLowerCase().includes(p.toLowerCase()), p);
    assert.match(SERVER_INSTRUCTIONS, /Do not call arkheia_verify on every reply/);
    assert.ok(SERVER_INSTRUCTIONS.split(/\s+/).length <= 400);
});

test("next_step per outcome", () => {
    const high = nextStepFor({ ...base, risk_level: "HIGH" })!;
    assert.match(high, /Investigating HIGH alert/); assert.match(high, /no commit, merge, deploy or send/); assert.match(high, /arkheia_report with detection_id det_abc123/);
    const med = nextStepFor({ ...base, risk_level: "MEDIUM" })!;
    assert.match(med, /Pause before relying/); assert.match(med, /det_abc123/);
    const low = nextStepFor({ ...base, risk_level: "LOW" })!;
    assert.match(low, /Carry on/); assert.match(low, /later turns out wrong/); assert.match(low, /det_abc123/);
    const na = nextStepFor({ assessed: false, risk_level: "NOT_ASSESSED", reportable: false })!;
    assert.match(na, /not a clean result/); assert.doesNotMatch(na, /arkheia_report/);
    const cand = nextStepFor({ ...base, assessed: false, risk_level: "NOT_ASSESSED", candidate_alert: "HIGH" })!;
    assert.match(cand, /HIGH warning/); assert.match(cand, /det_abc123/);
    const unc = nextStepFor({ ...base, risk_level: "LOW", host_confirmation: "unconfirmed" })!;
    assert.match(unc, /unconfirmed host/);
    assert.match(nextStepFor({ assessed: false, risk_level: "NOT_ASSESSED", host_confirmation: "unconfirmed" })!, /unconfirmed host/);
    assert.equal(nextStepFor(null), undefined);
});

test("withNextStep only touches results that carry an arkheia block", () => {
    const r: any = withNextStep({ response: "x", arkheia: { ...base, risk_level: "LOW" } });
    assert.equal(typeof r.next_step, "string");
    const plain = { memory: 1 };
    assert.equal(withNextStep(plain), plain);
});
