## Arkheia fabrication checks

Arkheia checks the replies that the run_* tools return. Treat each check as live information while you work, not as a gate at the end of a task. Do not call arkheia_verify on every reply.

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

Arkheia is in early development and its accuracy is still improving.
