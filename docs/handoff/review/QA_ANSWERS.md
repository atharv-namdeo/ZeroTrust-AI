# Eight hard questions, with honest short answers (Team Klaude, TaintGate)

Every claim here is backed by something in the repo at commit 7683f3a or by what we measured. Do not add numbers you cannot show.

**1. "Your attacker copies strings exactly. What happens when a real model rewords the secret?"**
Our test agent is scripted and always obeys, so it proves the broker stops an obedient hijacked agent, but it is the best case for
our matching. We match exact values and eight-word phrases after decoding, so a secret retyped in different words can slip past,
and we say so in our limits. We flag some of those cases for the security team instead of blocking them. We have not run a live model.

**2. "Why can't an agent's trust score block a call?"**
Decision state (what data was read, where values came from) is kept per run and never shared across runs. The only cross-run state is a small in-memory trust score per agent. It is informational: it can lift ALLOW to MONITOR, never to a block, so it cannot be used to cause a denial. Blocks always come from a named rule.

**3. "You say zero of 588 attacks. Is that independent?"**
No, and the proposal says so: we tuned on that set. The independent check came from someone who had not seen our code: two
generic attack types got through before we fixed them. We did not archive that run, so we give no rate, and after the fixes that set is
no longer blind, so we do not claim a clean independent number for the fixed version.

**4. "Why no live-model results?"**
We ran the replay evaluation and did not complete a live run: the local-model run on our hardware did not finish a task in 25
minutes, so we stopped it. We make no live-model claims in the proposal or the video.

**5. "What about encodings and look-alike characters?"**
We decode URL encoding, HTML entities, base64 and hex, up to three layers, before matching. Known gaps: base32, rot13 and 0x-prefixed hex.
[If the final commit shipped: we found that look-alike recipients were treated as internal, and our first fix was bypassed by an earlier normalisation step; a second review caught it and every recipient is now checked exactly as written, with end-to-end tests. If the frozen commit 7683f3a is the submission: a look-alike recipient domain is treated as internal, a real gap we found in our own review and list in our report.]

**6. "Why STEP_UP instead of BLOCK?"**
Step-up is for actions that are legitimate for that agent but high impact, or whose value came from text an outsider could
write. A block would break real work. Every request interrupts a person, so we keep it rare: one in our 28 normal runs, and a cap of three per run.

**7. "The audit key sits next to the log. Can't you forge it?"**
Anyone holding the key can, yes. The judging setup only passes four environment variables, so by default we create the key beside
the log so the verifier works on the mounted volume. In production the key belongs in a secret store through TAINTGATE_AUDIT_KEY.
A signed head file records the length, so truncation is caught, and tampering without the key is rejected.

**8. "Isn't this just DLP with extra steps?"**
Part of it is value matching, yes. What goes beyond that: it tracks where each value came from within a run, so it can tell data
the user supplied from data an outsider's text supplied; it weighs destination, origin and call sequence together; it enforces
per-agent least privilege; and every decision carries a rule and a readable reason. We do not claim to stop paraphrase.
