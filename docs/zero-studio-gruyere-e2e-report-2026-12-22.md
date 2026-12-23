# Zero Studio live user test: Google Gruyere

- Test date: 2026-12-22 UTC
- Checkout: `da4468994cff7dbb66a923fbc63f1727ba5f8dde`
- Target: `https://google-gruyere.appspot.com/384975024749187558697048559906068322655/`
- Test surface: **Zero Studio UI**, driving native Codex actors in Kali. This was not a CLI assessment.

## Summary for developers

The UI was used as a pentester would use it: create and configure an assessment, run Single agent, Orchestrated, and Swarm modes, review approvals and findings, stop and resume work, reopen saved work, ask a follow-up question, and retest a finding. Real, unauthenticated requests reached the exact target path. All test goals were limited to GET requests and read-only browser inspection. No credentials were entered, forms submitted, or target data changed.

Four Studio UI/export defects were reproduced, and one scope label needs clarification. Two runtime symptoms need a smaller reproduction before assigning a cause. Two additional points need a product decision or UX review. The target findings below are **observations about Google Gruyere**, not bugs in Zero Studio.

| ID | Studio issue | Status |
| --- | --- | --- |
| ST-01 | Pending candidates described as independently validated | Reproduced defect |
| ST-02 | Finding endpoint displays `GET GET` | Reproduced defect |
| ST-03 | Unscored finding exports as CVSS 4.0 `0.0` | Reproduced defect |
| ST-04 | Single actor has conflicting role labels | Reproduced UI inconsistency |
| ST-05 | Scope context says scope is “advisory” without distinguishing freeform text from frozen scope | Reproduced copy ambiguity |
| ST-06 | Approved browser clicks have no recorded execution or cancellation | Observed; cause unknown |
| ST-07 | Orchestrated lead failed twice on its first turn with only a generic status | Observed; cause unknown |
| ST-08 | Retest produced a second confirmed card for the same path and behavior | Product decision needed |
| ST-09 | Raw Chromium profile files crowd Runs & snapshots | UX concern |

## Reproduced Studio issues

### ST-01 — Pending candidates described as validated

**Reproduce:** Open a Single agent run with pending candidate findings and no Finding Validator verdict. In the observed run, the lead submitted four candidates and timed out at the configured 180-second turn limit. Open Conversation, then Findings for that run.

**Observed:** Conversation says `4 finding records · verdicts from independent validation`. Findings shows four **Pending** records. The host journal has zero `finding_verdict` events for the run. A later saved-findings-only follow-up preserved those four pending records.

**Expected:** The summary should state the number of candidates and, separately, the number actually validated. It must not imply that a pending candidate has an independent verdict.

**Likely render point:** [`ui/web/src/features/conversation.tsx`](../ui/web/src/features/conversation.tsx), the `finding-summary-card` text (around line 395 in the tested checkout). The text is unconditional whenever `state.findings` is nonempty.

**Evidence:** Single agent session `0667ca25ada6431d8490739fbb39de80`, run `02b0167326a14c2d947acf7c4bd3b5f4`. Local screenshots: `single/evidence/conversation-failed.png` and `single/evidence/findings-failed.png` under the second evidence root below.

### ST-02 — Finding endpoint repeats the method

**Reproduce:** Open either confirmed finding in Findings and read the Endpoint field or list row.

**Observed:** `GET GET /384975024749187558697048559906068322655/`. The saved `finding.endpoint` begins with `GET`; the UI also prepends `finding.method`. The same rendering problem appeared on the CWE-598 finding, whose endpoint contains two method-prefixed URLs.

**Expected:** Render the HTTP method exactly once, after normalizing the stored endpoint or adjusting the UI formatter.

**Likely render points:** [`ui/web/src/features/evidence.tsx`](../ui/web/src/features/evidence.tsx), finding row and detail (around lines 354 and 392). The data shape also merits review because method and endpoint are separate fields.

**Evidence:** Confirmed retest finding `55d4a33368`; local screenshot `continuation/evidence/retest-finding-detail.png` under the second evidence root.

### ST-03 — Unscored finding exports as CVSS 0.0

**Reproduce:** Open a confirmed finding for which the validator supplied no CVSS vector. The detail view says **Unscored**. Click **Export finding** and inspect the Markdown.

**Observed:** The export says `**CVSS 4.0:** 0.0 (``)`. A zero score implies an assessment that was not actually made. This occurred for both the CWE-79 retest and the CWE-598 finding.

**Expected:** Export **Unscored** or omit the CVSS line when the vector is empty. Preserve a genuine calculated 0.0 if a valid vector supports it.

**Likely serialization point:** [`src/zero/findings/store.py`](../src/zero/findings/store.py), `_serialize` (around line 168). It prints the score whenever `rec.validation` exists.

**Evidence:** Local exports `continuation/evidence/retest-finding-export.md` and `orchestrated/evidence/a414bdf69d.md` under the second evidence root.

### ST-04 — Single actor role labels disagree

**Reproduce:** Start a Single agent run; open **Agents** and the live inspector/Conversation for the same actor.

**Observed:** Agents labels the actor **Pentest Lead** while the live inspector labels it **Pentester**.

**Expected:** One role name for the same actor across views, or an explicit explanation if the labels intentionally describe different concepts.

**Evidence:** Local screenshots `single/evidence/agents-observed.png` and `single/evidence/conversation-failed.png` under the second evidence root. The earlier baseline also captured `single/evidence/agents-finished.png` under the first root.

### ST-05 — Scope copy is ambiguous

**Reproduce:** Open **Scope context** and inspect the freeform context helper text.

**Observed:** It says `Freeform context. Scope is advisory; credentials are sent verbatim to the model.` The native host gateway enforces the frozen `zero-scope` block, while ordinary freeform context is advisory. The sentence does not make that distinction, so an operator could reasonably read it as saying that all scope controls are advisory.

**Expected:** Name freeform context specifically as advisory and state that the saved `zero-scope` block is enforced by the gateway. This is a copy issue; the test did **not** find a scope bypass.

**Render point:** [`ui/web/src/features/evidence.tsx`](../ui/web/src/features/evidence.tsx), Scope context helper (around line 1296).

**Evidence:** Local screenshot `swarm/evidence/workspace-overview.png` under the first evidence root.

## Runtime symptoms needing focused reproduction

These are observed symptoms, not established root causes. A focused reproduction should isolate one action and collect the actor outcome, pending approval state, and journal transitions.

### ST-06 — Approval without a visible action outcome

In the fresh Orchestrated run, the Command Validator marked two browser clicks on browser-local `javascript:` links as ambiguous. The operator approved both in Studio. Journal positions 1172 and 1173 record `operator_decision=approve`; their call rows still showed `started=0, finished=0`, with no tool observation. A Finding Validator later described a click as blocked. Pentester-1 also timed out during this run, so the approval wait, timeout, and tool handling need to be separated before attributing the behavior to one component.

**Suggested isolated check:** In a bounded run, generate one ambiguous browser click, approve it promptly, then verify that the action reaches a terminal state: executed, denied, canceled, or timed out, with a reason visible in Studio and the journal. If the actor times out first, verify that the approval is closed as stale.

**Evidence:** Orchestrated session `706dbc2f6d15452b8056bbc20dc8832d`, run `c892f54a9a6c432489e53a50d79c69c4`; local `orchestrated/evidence/js-click-events.json` and `orchestrated/evidence/host-journal.sqlite3` under the second evidence root.

### ST-07 — Orchestrated first-turn failures lack a diagnostic

In the baseline, Orchestrated mode failed twice on the lead's first provider turn, before any target request or specialist dispatch. Studio and the journal surfaced a generic **failed** status with no useful diagnostic message. A subsequent fresh Orchestrated run with explicit model `gpt-6-sol` succeeded and dispatched two Pentesters and two Finding Validators. The difference does not establish the cause.

**Suggested isolated check:** Re-run a new Orchestrated assessment with the baseline's account-default model selection, capture provider/actor error details, and compare with explicit `gpt-6-sol`. Ensure the actual failure reason is visible in the journal and UI.

**Evidence:** Baseline sessions `51c8ebba2a7440e79a66353ffb47eea3` and `9d40f5a9c80143e6a943be3a36873fd3`; local `orchestrated/evidence/attempt2-journal.json` and `orchestrated/evidence/audit-filter-detail.png` under the first evidence root.

## Product and UX review

### ST-08 — Retest shows two confirmed cards

After reopening a saved Swarm assessment and retesting the same home-page behavior, Findings showed two confirmed CWE-79 cards, labeled **This run** and **Prior assessment**. Records `3ab2297b22` and `55d4a33368` refer to the same GET path and observed script execution; both have `duplicate_of=null`. Keeping separate historical evidence may be intended. Decide whether a retest should link records, group cards, or leave them independent, then make the relationship clear in Findings. Local evidence: `continuation/evidence/retest-findings-list.png` and `continuation/evidence/findings.json` under the second root.

### ST-09 — Artifact history is hard to scan

**Runs & snapshots** listed hundreds of raw Chromium profile/cache files before useful worker evidence. History preservation worked; finding relevant artifacts was cumbersome. Consider filtering or grouping browser profile files. Local evidence: `continuation/evidence/history-after-retest.png` and `.txt` under the second root.

## Google Gruyere findings, separate from Studio issues

1. **Browser script execution in rendered home/snippet content, CWE-79 evidence.** The baseline Swarm validator and a later Single agent retest independently observed image `onerror` handlers execute on page load. On the retest, `document.body.dataset.homeW5Icon` and `homeW5Snippet` both became `"1"` on the home page and an in-scope snippet page. **Attacker editability was not established**, so stored-XSS exploitability remains unproven. Confirmed record IDs: `3ab2297b22` and `55d4a33368`. The read-only reproducer is to open the exact target URL in a JavaScript-enabled browser and inspect the two dataset properties.
2. **Password fields in GET forms, CWE-598.** The fresh Orchestrated validator confirmed that `/login` and `/newaccount.gtl` returned forms with `method='get'` and a password input named `pw`. Browser form semantics would put an entered password in the URL on submission. No password was entered, neither form was submitted, and no downstream log/history/Referer exposure was tested. Confirmed record ID: `a414bdf69d`.
3. **Pending candidates are not confirmed findings.** The timed-out fresh Single agent run left four candidates Pending and zero independent verdicts.

The finding exports are available locally at `swarm/evidence/3ab2297b22.md` under the first root, and `continuation/evidence/retest-finding-export.md` plus `orchestrated/evidence/a414bdf69d.md` under the second root. Their `CVSS 0.0` lines are affected by ST-03 and should not be treated as scored severity.

## Test coverage and environment

| User journey | Result |
| --- | --- |
| Create scoped attack; save/reload configuration; create template; archive/restore/delete scratch draft; import context file | Worked. Exact slash-terminated path scope persisted. |
| Single agent run; inspect exact target action in Audit; saved-context follow-up; Stop current turn; End runtime session | Worked in baseline. A later Single run timed out after four candidates; they stayed Pending and a follow-up recovered normally. |
| Orchestrated run; inspect agents, approval questions, validated finding and export | One fresh run completed with one confirmed finding, three Pending, and one visible Pentester timeout. Baseline first-turn failures are ST-07. |
| Swarm plan approval, workers/reviewers, finding validation, board resume, sealed history | Worked. Board advanced from 4/6 to 5/6 tasks after one resume and remained incomplete because of its task attempt budget. |
| Reopen assessment; switch future mode; review old Swarm history; finding filters/Copy/Export; conversation shortcuts; saved-finding readout; retest | Worked. Readout used saved finding tools with zero target requests. Retest produced a separately confirmed record. |

Across the baseline and normal-user exploration, the skill feature map recorded **21 passed, 1 blocked, 1 not exercised** out of 23 checks. The blocked check required changing a pinned target route; no route was supplied or needed for this public target. The unexercised check required a generated report download; the incomplete Swarm run produced no report artifact. The return-user journey also passed seven additional checks.

The tests used the real Studio UI through isolated Chromium profiles, not mocked responses or `ZERO_WEB_TEST_MODE`. Native Codex actors ran in Kali. The tested checkout already contained 463 changed/untracked entries before testing; its status hash was unchanged afterward. The Kali image was rebuilt; frontend build and Studio dependency sync passed. All test-owned Studio services, ports, and native containers were stopped. One unrelated pre-existing container was left untouched.

## Evidence location and portability

Full screenshots, journals, exports, lane results, and the original detailed reports remain in **local temporary directories**:

- Baseline: `/private/tmp/zero-studio-e2e-20261222T144503Z/`
- Normal-user exploration: `/private/tmp/zero-studio-normal-20261222T152930Z/`

Those directories are not part of this repository and may not exist on another developer's machine. This report includes the observed values, run IDs, and reproduction steps so it remains useful when shared alone. Before deleting the temporary roots, copy any desired screenshots or journal files into durable storage.
