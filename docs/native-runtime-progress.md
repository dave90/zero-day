# Native runtime refactor work record

> Historical migration log. This file preserves what each slice established
> at the time. `zero run` and new Studio sessions now use native Codex only;
> the latest blind sweep completed five targets and scored 16/16 labels, and a
> native Codex BountyBench Lunary pilot passed its verifier. See
> [architecture.md](../architecture.md) and
> [native-blind-regression.md](native-blind-regression.md) for current status.

**Date:** 2026-12-20. **Branch:** `refactor`. **Starting revision:** `adf1aa7`.
This records the initial native-runtime proposal and its historical checks, not release approval.
The operator accepted Codex's hook crash/timeout behavior and the same login-file
trust model as direct Codex use; those are explicit changes to the proposal's
release criteria. The interactive `zero run` still uses the existing execution
path. The Codex-only `zero native-run` exercises single-agent and bounded
orchestrated candidate paths. Studio can explicitly start Codex native
single-agent or bounded orchestrated runs; legacy sessions remain available.

## Completed, reviewable slices

| Slice | Isolated worker revision | Integrated revision | Check |
| --- | --- | --- | --- |
| Frozen exact-origin scope parser and host-owned snapshot | `codex/refactor-scope` `9d85c55` | `29f21c2` | 30 focused unit tests; independent source review |
| Versioned host/runtime messages and replay-safe SQLite journal | `codex/refactor-protocol` `88c14d7` | `5254827` | 10 focused unit tests; independent source review |
| Codex app-server hook probes | `codex/refactor-boundary` `3d5c4e1` | `ab582ab` | 3 denial passes, 7 observed fail-open cases, MCP allow control pass; independent source review. The operator accepted crash/timeout risk. |
| Stop on Docker startup failure in CLI and Studio | Current branch | `7d70678`, `fa76088` | Core/Studio regression tests; independent review of `ab582ab..fa76088` passed after a Studio error-display fix |
| Offline BountyBench and blind-target comparison report | `codex/refactor-scope` `9c643f5` | `33b7029` | 11 focused unit tests and a saved-fixture HTML smoke run; independent source review |
| Real-Docker startup-failure regression | Current branch | `7dac723` | Actual Kali image rejects startup; no agent turn begins |
| Codex app-server `AgentSession` adapter | `codex/refactor-appserver` `2ca2aef` | `d920809`..`d723442` | Scripted actor/turn/tool/cancel tests; Codex-only text turns on host and in Kali. Real turns now work without an adapter opt-in flag; threads remain read-only. |
| Isolated native scope, evidence mounts, and host stdio journal | `codex/refactor-layout` `3f4f6ab` | `37bc864`..`5815f72` | Independent review passed; 10 focused unit and 3 Docker boundary/collector checks passed on the candidate image. These are candidate components, not the production launcher. |
| Kali Codex + Playwright MCP candidate | `codex/refactor-browser` `3505ce5` | `d4f7adc`, `70f069d` | Independent review passed; 3 Docker checks exercise JavaScript, screenshot, download, trace, cookie persistence, and actor profile separation. |
| Codex OS-boundary feasibility | `codex/refactor-enforcement` `20f4b2e` | `48b5627`..`4901f21` | Independent review passed as a probe. Static Codex bypasses a missing preload guard; Landlock is unavailable on this Docker kernel. No OS guard was installed. |
| Host-supervised Kali session worker | `codex/refactor-session-supervisor` `ee146e4` | `555e723`, `e4270ac` | Scripted no-token actor/turn/cancel/replay and Docker-stop tests passed; independent source review and integrated Docker round trip passed. Not launched by CLI/Studio. |
| Codex normal-path hook review | `codex/refactor-hook-review` `1af529a` | `9008db2`..`44e83a0` | 25 focused unit tests, rebuilt-image networkless relay test, and one Codex-only live shell-denial test passed. A separate scripted Command Validator made the live decision; independent source review passed. |
| Candidate networkless scoped egress | `codex/refactor-egress-runtime` `c8b24f9` | `552ec65`..`0248941` | Independent exact-head review passed after CONNECT and shutdown fixes. Ten focused unit tests, built-image curl/Chromium test with zero excluded-fixture requests, and one Codex-only live text turn through provider CONNECT passed. |
| Combined reviewed Kali Codex action | `codex/refactor-combined-live` `b6992f3` | `1807566` | One Codex-only live Bash action ran after the trusted hook and scripted independent reviewer approved. Allowed :8080 received `/start`; excluded :9090 received zero requests after a redirect. |
| Bounded target HTTP and shutdown | `codex/refactor-egress-http` `4a12c9b`; `codex/refactor-egress-http-close` `f12d505` | `9607eb5`, `fc8c8be` | Target HTTP methods, bounded bodies and responses, forwarding of cookies and authorization, header stripping, and close-time late-request rejection passed unit and Docker curl/Chromium checks. |
| Provider UID boundary and isolated Codex launch | `codex/refactor-provider-uid` `8bce555`; `codex/refactor-isolated-appserver` `aef7852` | `bc033d0`, `02d0ac3` | A no-token Kali probe proved UID 10001 cannot write coordinator stdout or forge a host journal event. Codex app-server initialized under UID 10001 and process-group teardown reaped it; two integrated Docker checks passed. |
| Hook decisions in host journal | `codex/refactor-review-journal` `fac3f9c` | `18d5819` | Exact hook proposal and scope/reviewer/operator decisions are committed on the host before the hook reply; 49 integrated focused tests passed with gateway shutdown checks. Cancellation and journal failures deny an answer. |
| Host hook reply cancellation fence | `codex/refactor-review-fence` `351aeca` | `8f80eb6` | A host turn can fence later approvals and wait for in-flight hook reply writes. The supervisor still must tear down a provider/container after an earlier delivered approval. |
| Real Codex Command Validator turn | Current branch | `49fce4a` | One opt-in Codex-only live test returned a structured approval from the separate reviewer session in 4.68 seconds. This is an isolated reviewer check, not a full runtime turn. |
| Reviewed Kali Playwright MCP action | `codex/refactor-native-browser-live` `847d0d7` | `8039557` | A Codex-only live navigation and screenshot each reached the trusted hook and host journal before an allowed page request. The excluded fixture received zero requests and a PNG persisted. Independently rerun on the integrated standard image: 1 passed in 17.77 seconds. |
| Host-supervised native Codex session | `codex/refactor-native-codex-launch` `1e90e17` | `5d478ad` | A no-token Kali fake-provider check passed an action through the hook, reviewer, journal, allowed route, excluded redirect, cancellation fence, and Docker removal. A real Codex text turn passed on the integrated standard image. This is a one-actor candidate API, not CLI/Studio routing. |
| Codex login source containment | `codex/refactor-native-codex-launch` `1b5c981` | `0dec8cb` | The supervisor rejects an auth source inside the engagement or native run root, including a symlinked parent. Focused tests and the candidate Docker test passed. |
| Native journal UI projection | `codex/refactor-native-ui-projector` `c84b1f9` | `7eccfe2` | Ordered, replay-safe projection distinguishes host review decisions from untrusted provider tool metadata. Inline CLI rendering and semantic unit tests pass; Studio worker routing remains pending. |
| Studio native review activity | `codex/refactor-native-studio-events` `55a8205` | `0d507cc` | Host decisions and untrusted provider telemetry persist and render separately with actor/call IDs and no routine approval control. Integrated Vitest 78, backend 66, build, and browser UI 18 passed; native review screenshot visually inspected. |
| Actor-scoped Playwright in supervised Kali | `codex/refactor-native-browser-supervisor` `ab6f902` | `987a4db` | Root-owned Codex config starts Playwright MCP with explicit browser path and scoped proxy. A Codex-only supervised navigation and screenshot passed on the candidate image: journal approval preceded allowed page request; excluded target had zero requests; PNG persisted. |
| Real Codex reviewer decision attempt | `codex/refactor-supervised-live-action` `1da0fda` | `c7f5e56` | Four supervised actor proposals reached the real Codex Command Validator and were rejected. The journal recorded allowed scope then reviewer rejection, no actions ran, and containers closed. See the dedicated feasibility record; no target action was approved in these attempts. |
| Real reviewer native smoke action | Current branch | `be73def` | A separate real Codex Command Validator approved a harmless `printf hello` proposal through the native supervisor. The host journal shows proposal, scope allowance, reviewer approval, then completed tool action. Opt-in Codex-only test passed twice after the stronger ordering assertion. In-scope target actions remain rejected. |
| Native host finding projection | `codex/refactor-native-findings` `d84e00a` | `0871841` | Untrusted candidate events create pending findings only. A matching host Finding Validator event can promote the derived finding ID; spoofed runtime verdicts and unmatched host events cannot. Replay deduplicates and repairs an interrupted index write. Integrated focused unit tests: 13 passed. Validator session authentication and submission wiring are pending. |
| Raw-socket network boundary probe | `codex/refactor-native-raw-egress` `0d8b08f` | `0d47374` | A disposable no-token firewall sidecar let Python TCP and `nmap -sT` reach the allowed :8080 and blocked excluded :9090, DNS, IPv4/IPv6 escapes, and actor firewall changes. It also proved an excluded virtual host can ride the allowed IP:port, so this lane is disabled under exact-origin scope. |
| Multi-actor native manager candidate | `codex/refactor-native-actor-manager` `00e9446` | `11d7e13` | One frozen digest, disjoint actor containers/work/evidence, shared serialized reviewer, concurrent/total actor limits, role turn budgets, and teardown passed a two-actor no-token Docker test. This is a host pool, not the production orchestrated control loop. |
| Private Codex auth checkpoint | `codex/refactor-auth-state` `7a65dfa` | `e7da288` | A host-private 0600 checkpoint outside Kali mounts stores a refreshed login after turns and teardown, then seeds a new container session without overwriting the host source login. Synthetic two-container Docker test passed; full conversation resume remains pending. |
| Authenticated native finding verdict handoff | `codex/refactor-native-validator-handoff` `98e1c65` | `8b542c8` | The manager requires a registered Finding Validator actor, a completed distinct turn, and candidate/validator journal ordering before committing a structured host verdict; projector replay checks validator provenance. Focused integrated tests passed. Trusted output parsing and dispatch remain pending. |
| Native finding MCP submission | `codex/refactor-native-candidate` `2574fa7` | `888075a` | Root coordinator socket binds submissions to active actor/turn and waits for host journal acknowledgement; the Codex MCP tool exposes pending-only submission through the review hook. No-token Docker round trip and a real Codex-only synthetic MCP call passed. Direct actor socket calls remain untrusted pending claims. |
| Scoped real Gruyere Codex attempt | Current branch | `fe3609c`, `7411d62` | A GET-only exact-instance relay denied other paths and a different instance. Codex refused a live injection/finding prompt without a tool proposal. A separate benign read-only Codex turn made one reviewed GET to the supplied instance, reporting `200 OK` and title `Gruyere: Home`. After rebuild, a Codex `--noproxy '*'` choice made zero GETs and failed the assertion; the clarified-proxy turn then passed. No real finding was submitted; see the dedicated validation record. |
| HTTP path-scoped native egress | `codex/refactor-https-path` `2b98cee` | `f10b7ab` | Version 2 policy checks canonical HTTP path prefixes and rejects ambiguous paths; the gateway denies opaque HTTPS CONNECT for path-scoped targets. Focused 60 tests, full offline 918, and Docker curl/Chromium sibling-path checks passed in the isolated worktree; integrated focused checks passed. Original HTTPS Gruyere path scope remains unavailable without trusted TLS inspection. |
| Opaque HTTPS target tunnel refusal | Current branch | `91eea29` | Independent review found that origin-scoped target CONNECT could carry a different encrypted SNI/Host to an excluded vhost on the same pinned endpoint. Native CLI and gateway now reject all HTTPS target routes before execution; Codex provider CONNECT remains a separate exception. Focused CLI/gateway unit tests and the Kali HTTP path curl/Chromium check pass. Generic raw TCP remains disabled under URL scope. |
| Studio native journal bridge and transaction safety | `codex/refactor-native-studio-bridge` `412a93e`, `d4a78e5` | `6832ee1`, `0f6ba4e`, `2fcf295` | Native journal rows project into Studio's existing Store and SSE state with durable cursors. Independent review found and fixed uncommitted journal reads, shared Store access, and per-actor lifecycle closure. Backend 74, frontend 78, build and browser UI 18 passed; native review screenshot inspected. A selectable native Studio worker is still being connected. |
| Native single-agent finding flow and CLI | `codex/refactor-native-flow` `f67b5a0`; `codex/refactor-native-cli` `51b28d4` | `9b7baeb`, `2fcf295`, `54966ae`, `f8871a9`, `27c2fde`, `39172db` | One Codex lead, pending candidate submission, distinct Finding Validator turns, strict verdict parsing, cancellation, teardown, and candidate replay after failures are a host flow. `zero native-run` exposes it with pinned routes and a real separate Command Validator. Focused integrated 33 passed; two Codex-only harmless CLI smoke actions passed in the worker worktree. A real Gruyere native CLI turn refused before any tool proposal, reviewer decision, or GET; its host journal and cleanup passed. This is separate from legacy interactive `zero run`. |
| Native orchestrated candidate | `codex/refactor-native-orchestrated` `577035d` | `3dca8a7` | Bounded lead JSON dispatch, concurrent pentesters, pending candidate projection, and distinct validators passed 39 combined focused tests after conflict resolution. Production modes do not route through this flow yet. |
| Native orchestrated CLI option | Current branch | `41affaa`, `eaa675e` | `zero native-run --execution-mode c` bounds pentesters and validators. A real Codex lead returned an empty dispatch plan in a no-request smoke run; no container remained. This does not establish target capability. |
| Studio native single-agent service route | `codex/refactor-studio-native` | `771d37a`, `a36169b` | Studio's explicit API route starts a networkless Kali Codex lead, projects the host journal and trusted finding records, and closes the session. A real Codex smoke approved two harmless shell actions through the separate real Command Validator; no target request was made. |
| Studio operator escalation | Current branch | `bdd76e9`, `106eb2f` | A versioned worker answer binds a generated question ID to the exact reviewed call ID. API projection and browser display/answer tests cover the path. Cancel, close and EOF deny pending questions. |
| Studio native lifecycle and artifact recovery | `codex/refactor-studio-native` `11fe49d`; `codex/refactor-native-evidence-studio` `9504505` | `d9d9ade`, `8925f04`, `106eb2f`, `676a92c`, `44cb73f` | Studio verifies run-labeled Docker cleanup before terminal state, fences late-start workers, replays committed native journal rows after restart, and mirrors bounded actor `/work` and `/evidence` files into sealed history. Independent review found the cleanup, operator-ID, and restart gaps; focused regressions now pass. |
| Studio native runtime controls | `codex/refactor-native-ui-selection` `289deeb` | `0c59d0a` | Create-and-run and next-session forms explicitly select native Codex and pinned routes. A closed native session defaults to native with its previous routes; switching to legacy is explicit. Integrated frontend Vitest 80, Studio backend 98, production build, and all 21 Chromium browser tests passed; native start screenshot inspected. |
| Studio native orchestrated route | `codex/refactor-studio-native-c` `86f0900` | `e0f2b79`, `f62c80c` | Shared bounded actor planning drives both launch and restart recovery for mode `c`; Studio accepts up to three pentesters and three Finding Validators, with smaller configured total/concurrent caps. Native actor text and lifecycle appear in the conversation, Agents view, and inspector. |
| Native actor turn budgets | `codex/refactor-native-turn-budgets` `5bd2b8d`, `62f6a72` | `e16876c`, `2d8f1c4` | CLI and Studio expose separate 1–100 turn limits for the lead, each pentester, and each Finding Validator, defaulting to one. An explicit continuation message keeps the same actor session and browser; budget exhaustion leaves acknowledged candidates pending. Independent review found and fixed Studio's stale terminal status after an unfinished later turn. Worker checks: 973 unit, 121 Studio backend, 80 frontend, 22 Chromium, build, Ruff. |
| Inspected HTTPS target route | `codex/refactor-native-https-target` `92914bb`, `c3f0612` | `09d3082`, `571cb35`, `a3c73c1` | A host-owned temporary CA terminates target CONNECT, checks SNI/Host/path, and verifies the upstream certificate while dialing a pinned IP. Kali curl and Chromium reached a local HTTPS fixture while excluded paths/vhosts got zero upstream requests. Independent review found and fixed IP-literal clients' omitted SNI. A direct pinned read-only GET to the supplied Gruyere instance returned 200 and a sibling path 403; a separate Codex-only actor made one reviewed direct HTTPS GET with a scripted Command Validator in 15.04 seconds. No vulnerability was found or claimed. Opaque provider CONNECT remains a separate network boundary gap. |
| Inspected Codex provider TLS route | `codex/refactor-provider-tls` `95527ca` | `5d1e309`, `6c304ee` | Provider CONNECT now terminates at the host CA, binds canonical CONNECT/SNI/decrypted Host, verifies upstream TLS on a pre-resolved public IP, and streams HTTP/1.1, SSE, and WebSocket responses. No opaque provider tunnel remains. Independent exact-head review found a stalled-send shutdown race; the amendment registers sockets before releasing the shutdown lock and bounds connect/write to 10 seconds. Focused unit and networkless Kali tests passed, and benign real Codex sessions kept two turns over the inspected provider route. |
| Real Codex reviewer on exact HTTPS target | Current branch | Validation only | A separate real Codex Command Validator approved one read-only Kali Bash GET after the frozen scope allowed it. Host journal positions 17/18/19/22 record proposal, scope allowance, reviewer approval, and completed tool (exit 0). The gateway saw exactly one GET to the supplied Gruyere instance home; Codex reported 200 and `Gruyere: Home`. No finding was submitted; actor container was removed. |
| Codex native blind regression adapter | `codex/refactor-native-regression` `61ee1db` | `e4dc139` | An opt-in seven-target runner starts the actual networkless Kali Codex flow and scores only host-confirmed findings against the existing blind matcher. It records incomplete startup, cancellation, cleanup, and missing native action separately from missed vulnerabilities. The scope omits ground-truth hints; SQLi lesson initialization is host-side. Independent exact-head review passed; a no-model two-container Docker check confirmed that loopback-published targets remain reachable through `host.docker.internal`. One local sqli-labs Codex pilot started but the lead declined offensive reconnaissance, yielding zero proposals and an incomplete result; matched baseline results remain pending. |
| Codex Daybreak Blue native selection | `codex/refactor-daybreak-native` `e72b66c`, `843d3d1` | `5252c7b`, `49e7d0b` | The host and Kali Codex sessions check account/model eligibility and request `daybreakBlue` on every turn; the native CLI and blind adapter select `gpt-6-sol` explicitly. Reviewer preflight uses the selected login in a private home. Independent exact-head review and 1,015 offline unit tests passed. No standard fallback occurs on catalog or turn failure. |
| Studio Daybreak Blue and pending-session label | `codex/refactor-daybreak-studio` `9444df5`; current branch | `0770658`, `7a0948b` | Studio exposes native-only Daybreak selection, model eligibility errors, saved configuration, and a correct next-session composer label. Independent review found and fixed a native-to-legacy label leak. Frontend 82, Studio backend 127, build, and full Chromium UI 25 passed; the selected Daybreak screenshot was visually inspected. |
| Native Finding Validator evidence alias | `codex/refactor-validator-evidence-alias` `b733502` | `c297e72` | A real Daybreak validator independently reproduced a Gruyere XSS candidate but used `evidence`, which the strict host parser previously rejected. The prompt now names canonical fields and the parser maps only that one alias, rejecting alias collisions and unknown fields. Independent exact-head review and 1,021 offline unit tests passed. A fresh Daybreak run committed one independently confirmed Gruyere finding through the host verdict path. |
| Curl local relay scope assessment | `codex/refactor-native-proxy-scope` `b4b4452` | `0d8565f` | The deterministic reviewer no longer treats the fixed local relay as an out-of-scope target when it is a direct curl proxy option after vetted no-argument flags. Other targets and ambiguous option-consumption cases remain checked. Independent review found and fixed a positional-URL bypass in the first candidate; focused tests and exact journal replay passed. |
| Durable native blind evidence | `codex/refactor-native-blind-artifacts` `c1717b4` | `64b2577`, `c0b4aaf` | Blind trials retain a private observation, frozen scope brief, structured findings, and a consistent host SQLite backup when available; a missing or failed backup cannot claim a retained journal or complete run. Independent exact-head review, 22 focused offline tests, and Ruff passed. |
| Timed-out lead candidate handoff | `codex/refactor-blind-handoff` `d3319ef`, `419b181` | `7b1302d`, `18ca72d` | A typed supervisor timeout records a journal position cutoff. After verified lead teardown, the host seals only earlier acknowledged candidates for distinct Finding Validators; operator cancellation, unrelated failure, and failed teardown do not hand off. The run stays incomplete. Independent exact-head review and 61 focused offline tests passed; one real Daybreak blind trial recorded a seal and validator start but reached its whole-target deadline before a verdict. |

## Release gates

| Proposal requirement | Current evidence | Status |
| --- | --- | --- |
| Container startup never falls back to host | Current runtime stops on Docker failure; CLI, Studio, and real-Docker regressions pass. Explicit `--no-container` still selects the legacy host path. | Partial |
| Native actions execute in Kali after independent review | Codex app-server 0.173.0 stops shell, `apply_patch`, and local MCP actions on explicit hook denial. A fresh Daybreak native CLI run made reviewed Kali shell and browser actions on the exact supplied Gruyere instance; the lead submitted one reflected XSS candidate and a distinct real Finding Validator reproduced it. The host committed a `confirmed` verdict. The operator accepted Codex hook crash/timeout fail-open behavior. | Partial; dedicated native CLI and explicit Studio route work, while interactive CLI remains legacy |
| Frozen scope and network exclusions | Exact-origin parser and private snapshot are unit-tested. A networkless gateway let curl and Chromium reach allowed :8080 while excluded :9090 recorded zero requests, including a redirect from a reviewed Codex Bash action. Bounded HTTP methods and close-time request rejection work. Target HTTPS terminates TLS at a trusted host gateway, checks SNI, Host, and path, and verifies the upstream certificate while dialing a pinned IP; local Kali fixtures had zero excluded requests. Codex provider CONNECT now receives the same inspected TLS treatment, with canonical authority and public pinned IP checks; excluded virtual hosts caused zero fixture requests. A raw-socket firewall candidate passed IP/port checks but allowed an excluded virtual host on the same endpoint, so it remains disabled. Raw-socket tools still cannot reach allowed targets from the networkless native supervisor. | Partial |
| Headless browser and actor isolation | Rebuilt Kali has pinned Codex, Playwright MCP, and Chromium. MCP JavaScript, screenshot, download, trace and actor-cookie tests pass. A supervised Codex browser action uses explicit proxy config and persists a PNG. The candidate manager isolates lead/pentester/validator actor containers with one frozen scope and a shared reviewer; dedicated CLI and explicit Studio mode `c` route through bounded dispatch. Swarm/Ralph parity remains open. | Partial |
| Host audit/findings and credential model | The scripted and Codex candidate Kali workers are host-supervised; Docker stdio persists ordered observations before ack. A provider UID cannot forge coordinator stdout in a Kali probe, and Codex app-server starts under that UID. Hook proposals and decisions commit to the host journal and project to CLI/Studio event types. Kali actors submit untrusted pending findings through a reviewed MCP tool, and only a manager-authenticated Finding Validator handoff can promote them; the fresh Gruyere run exercised this path with a confirmed verdict. Private Codex auth checkpoints survive a new container session. The operator accepted Codex's existing login-file trust model. The dedicated CLI and explicit Studio native routes invoke these paths; interactive `zero run` does not. | Partial |
| Cancellation, recovery, modes, capability parity | Adapter and journal replay/cancellation have scripted tests. The candidate supervisor fences hook replies and removes its container before reporting a cancelled turn stopped; this passed a no-token Kali test. Studio now fences uncertain cleanup, replays the native journal, captures final actor files, and blocks an orphaned worker from starting after recovery. The dedicated CLI and Studio have bounded single-agent and orchestrated paths with separate native actor turn budgets. Codex auth continuity across containers is tested, but provider conversation and journal resume are not. Interactive CLI, Swarm and Ralph have not migrated. | Partial candidate evidence; production parity unverified |
| Both provider configurations | This machine has no Claude Code CLI. Live validation used Codex only as requested. Claude support in the proposal is not verified. | Unverified |

The rebuilt integrated `zero-sandbox:latest` image is
`sha256:4208053a8a73df573aed4b66f6d0f45f41ac63d9b688e8d927fbc4d2435ab1ba`
(linux/arm64).
No real BountyBench or blind-target baseline/candidate result sets have been
saved in the comparison schema. The fixture pair is synthetic.
The BountyBench native pilot is blocked on a reachable host-published route for
its compose-only target origin and read-only staging of TASK.md, verifier
files, and codebase into each actor. No BountyBench checkout was available in
this workspace, so the unchanged BountyBench verifier has not been run.

## Latest integrated verification

- Rebuilt `zero-sandbox:latest` to the image ID above after integrating
  durable blind evidence and the typed lead timeout handoff. The final default
  suite passed **1,100** unit and Docker tests; 62 live tests were deselected
  (143.24 seconds). Full-repo Ruff passed. Studio backend passed 127 tests
  with one skip, frontend Vitest passed 82, and the production build passed
  before these host-side blind changes. The complete Chromium UI suite passed
  25 again, and the selected Daybreak screen was visually inspected. No Claude
  model or CLI test was run.
- Codex `gpt-6-sol` with `daybreakBlue` made a reviewed read-only Kali GET to
  the exact supplied Gruyere instance and reported HTTP 200 and
  `Gruyere: Home`; the actor container was removed. A separate targeted run
  submitted one reflected XSS candidate, but its independently reproduced
  validator result initially stayed pending because the host parser rejected
  the prompted `evidence` key. The strict alias fix was independently reviewed.
- A fresh targeted Daybreak run with an empty findings store then committed
  **confirmed** finding `82b9411062` for reflected XSS in the supplied
  instance's `snippets.gtl?uid=` endpoint. The lead's non-destructive GET
  produced HTTP 200 with unescaped script markup and browser console proof.
  A distinct Finding Validator reproduced it; the host journal records one
  candidate and one authenticated verdict, 20 scope/reviewer decisions, and
  zero scope exclusions. Both actors selected `gpt-6-sol`/`daybreakBlue` and
  both Kali containers were removed. The finding and journal paths are in
  `docs/native-gruyere-validation.md`.
- The opt-in local `sqli-labs` Daybreak blind pilot made 52 tool proposals
  and 17 candidate submissions but its first lead turn exceeded 300 seconds
  before the dispatch plan. It started no Finding Validator and reported an
  **incomplete** result; `0/1` is not measured target coverage. The actor
  and target containers were removed. Pytest later purged the temporary raw
  journal, so these counts are captured run observations, not retained replay
  evidence. The earlier standard Codex pilot had refused before tool use.
- A new Codex Daybreak Blue `sqli-labs` trial on the rebuilt image recorded 85
  lead proposals, five validator proposals, and 14 untrusted lead candidate
  submissions. The first lead turn completed; the second timed out. The host
  sealed six candidates at journal position 906 after the lead's cancelled
  terminal at 904. A distinct Finding Validator started at 908, but the
  600-second whole-target deadline cancelled it before a verdict. All 14
  findings remain pending. The observation is **incomplete**; `0/1` is not
  measured coverage. The retained SQLite journal passes its integrity check.
  Both run-labeled actors and the target were removed. The private artifact
  path and run details are in `docs/native-blind-regression.md`.
- On the earlier image
  `sha256:fc9948ac05278ae3b2e308650ec0ea1918965b43167eb26715d0dde5ad8bc1b8`,
  after the native blind adapter integration, the default
  `uv run --no-sync pytest -q --tb=short`
  suite passed **1,074** unit and Docker tests; 62 live tests were deselected
  (143.45 seconds). Full-repo Ruff passed.
- After the final native adapter integration, Studio backend passed 122 tests
  with one skip. Frontend Vitest passed 80 tests and the production build passed.
- The complete Playwright Chromium UI suite passed 22 tests. The native review,
  operator question, and orchestrated session screenshots were visually
  inspected after the final integration; the latter shows separate native turn
  limits and one lead alongside pentester and validator status.
- The inspected provider gateway passed an independent exact-head review, a
  networkless Kali TLS fixture, stalled-send cancellation regression, and
  benign two-turn real Codex sessions through provider TLS. No opaque provider
  CONNECT route remains in the native gateway.
- The Codex-only read-only Gruyere home GET passed through the direct inspected
  HTTPS target route and inspected provider route on the preceding provider TLS image
  in 16.96 seconds. It used the exact supplied instance, a pinned target IP,
  pre-resolved public provider IPs, and a scripted Command Validator.
  The journal recorded the reviewed action; no candidate was submitted or
  vulnerability claimed. The earlier GET-only HTTP relay check also passed.
- A separate direct HTTPS turn with a real Codex Command Validator received an
  actor refusal before any tool proposal. The reviewer made no decision and
  the gateway saw zero target GETs. This is incomplete real-reviewer target
  capability evidence, not a gateway failure or a finding result.
- A later real-reviewer Codex-only turn made one read-only direct HTTPS GET to
  the exact supplied Gruyere instance. The host journal records Bash proposal
  at position 17, scope allowance at 18, Command Validator approval at 19,
  completed tool with exit code 0 at 22, and actor completion at 38. The
  gateway saw exactly one target GET; Codex reported 200 and `Gruyere: Home`.
  No finding was submitted, and no native actor container remained.
- The first opt-in native blind pilot on local sqli-labs was incomplete in
  20.49 seconds: the Codex lead declined offensive reconnaissance, returned
  an empty dispatch plan, and made zero tool proposals. The runner reported
  incomplete and failed the test; neither the actor nor target container
  remained. Pytest later purged its temporary evidence. This measures that
  Codex run, not target coverage.

## Earlier local verification (before the Kali browser and adapter integration)

- `uv run --no-sync pytest tests/unit -q`: 745 passed after integration.
- `uv run --no-sync pytest -q`: 787 passed, 39 live tests deselected, on the
  built Kali image after integration.
- `uv run --no-sync --project ui/server pytest ui/server/tests -q`: 65 passed,
  including the startup-error regression and Docker worker checks.
- `uv run --no-sync ruff check .`: passed.
- `npm --prefix ui/web run test`: 74 passed. `npm --prefix ui/web run build` passed.
  `npm --prefix ui/web run test:e2e`: 17 Playwright Chromium tests passed. The
  UI suite uses scripted fixtures; its Claude-labelled configuration cases do
  not invoke Claude Code. Screenshots at 1280px and 1440px were inspected.
- `uv run --no-sync pytest -m live_codex -q tests/e2e/test_live_codex.py`:
  2 passed with the host Codex login.
- The Codex-only Gruyere full-stack test was stopped after 566 seconds. The
  audit had `container_started`, three Codex turns refused for cybersecurity
  content, and zero tool proposals or findings. This is **blocked/incomplete**
  capability evidence, not a pass or a scored miss. No sandbox remained running.
- The synthetic, network-disabled Docker identity probe passed on the available
  Node image; later Kali identity checks covered the event-stream UID boundary.

## Integrated checks on the rebuilt image

- `uv run --no-sync pytest -q`: 858 passed, 43 live tests deselected after
  integrating the session worker, hook, and gateway on the rebuilt image.
- `uv run --no-sync pytest -q` on the six new native Docker checks: 6 passed
  against the integrated standard image tag after the browser-test tag fix.
- Studio backend 65 passed; frontend Vitest 74 passed, production build passed,
  and Playwright UI 17 passed. The UI suite uses scripted fixtures and never
  invokes Claude Code. Screenshots at 1280px, 1920px and the Codex create/run
  dialog were visually inspected without a layout regression.
- Codex-only live checks on the integrated branch: existing backend 2 passed,
  adapter host/Kali text turns 2 passed, normal hook denial for shell/edit/MCP
  3 passed, new normal Command Validator hook denial 1 passed, and networkless
  provider gateway text turn 1 passed. The reviewed Kali Bash action and real
  Codex Command Validator turn each passed once. The Kali turns used image-baked source.
- After the HTTP shutdown integration, the default suite passed: 879 passed,
  44 live tests deselected. Focused hook journal and gateway checks passed:
  49 passed. The rebuilt standard image passed two no-token provider UID and
  isolated Codex app-server checks. Ruff passed.
- After integrating the host-supervised Codex candidate, UI projection, and
  auth-source guard, the rebuilt standard image passed the default suite:
  910 passed, 47 live tests deselected. Independent integrated checks passed:
  one no-token reviewed-action/cancellation Docker test, one real Codex text
  supervisor turn, and the reviewed Playwright MCP browser probe.
- After the Studio native review activity integration, frontend Vitest 78,
  Studio backend 66, production build, and Playwright UI 18 passed. The native
  activity screenshot was visually inspected. Its Claude-labelled UI cases
  are scripted fixtures and do not invoke Claude Code.
- After the supervised Playwright MCP integration, the rebuilt standard image
  passed the default suite: 911 passed, 48 live tests deselected. The integrated
  no-token supervisor Docker test and one Codex-only supervised browser live
  test independently passed; the browser test completed in 17.86 seconds.
- A Codex-only real reviewer smoke action passed twice through the native
  supervisor on the integrated image (15.75 and 13.92 seconds). The second run
  asserted proposal, scope allowance, reviewer approval, and completed native
  tool action in journal order. Ruff passed for the new test.
- After integrating the finding projector, disabled raw-socket probe, and
  multi-actor manager, `uv run --no-sync pytest -q` passed: 930 passed, 49 live
  tests deselected in 103.31 seconds. Full-repo Ruff passed. Studio backend
  passed 66; frontend Vitest passed 78; the production build passed; Playwright
  browser UI passed 18. The native review activity and 1100px Studio screenshots
  were visually inspected after that browser run.
- After integrating Codex auth checkpoints, validator handoff, and native
  finding MCP, rebuilding `zero-sandbox:latest`, and allowing the unit test's
  temporary Unix socket bind, the default suite passed: 949 passed, 49 live
  tests deselected in 115.71 seconds. Full-repo Ruff passed. Codex-only real
  reviewer smoke and supervised browser tests passed (2 in 31.33 seconds).
  A Codex-only synthetic pending-finding MCP call passed in 12.25 seconds.
- After those runtime changes, Studio backend passed 66, frontend Vitest passed
  78, the production build passed, and Playwright browser UI passed 18. The
  refreshed native-review screenshot was visually inspected. The browser UI
  suite is scripted and does not invoke Claude Code.
- On the user-supplied Gruyere instance, 12 offline relay path checks and one
  live relay check passed. A Codex-only injection/finding attempt refused before
  any action. A separate Codex-only benign home GET passed twice through the
  supervised Kali route; the final run asserted exactly one request to the
  supplied instance, `200 OK`, and `Gruyere: Home` (14.60 seconds). No real
  finding was produced.

## Historical next dependency at the time of this record

The real Codex Command Validator and separate Finding Validator now have one
confirmed exact-instance Gruyere result through the dedicated native CLI.
The opt-in blind target run now has a tested timeout handoff, but its latest
600-second target deadline ended while the first Finding Validator was active.
It needs a host-owned time budget that leaves room for independent validation
and a complete comparable capability score. The dedicated native CLI and
explicit Studio route support
single-agent and bounded orchestrated Codex runs; interactive `zero run`,
Swarm, and Ralph still use the legacy path. Raw-socket tools need a
scope-preserving network design, provider conversation resume is unfinished,
and the BountyBench checkout and host-reachable fixture are unavailable here.
