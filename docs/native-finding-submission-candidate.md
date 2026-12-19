# Native finding submission candidate

The candidate Codex supervisor configures a `zero_findings` MCP server with one
tool, `submit_candidate_finding`. Its input is a `Finding` object. Normal Codex
MCP calls enter the existing PreToolUse Command Validator hook before execution.

The MCP server runs as the untrusted actor UID. It sends at most 64 KiB of JSON
to a Unix socket owned by the root Kali coordinator. The socket accepts only a
`finding` object. The coordinator supplies its own actor, session, run, and
currently active turn IDs, strips fields outside the `Finding` model, and emits
one `candidate_finding` runtime event. It replies with a candidate event ID and
derived finding ID only after the host collector acknowledges that event in
`RuntimeJournal`. Submissions outside an active turn are rejected.

The actor UID can connect to this local socket directly, bypassing the MCP
hook. That can create **untrusted pending candidates only**. It cannot emit a
host event, select a verdict, or write `.pentest/findings`; the engagement
findings directory is absent from the actor container. Only the host
`NativeFindingProjector` and authenticated Finding Validator handoff can later
commit a verdict.

The no-token Docker test uses a fake Codex app-server to exercise the real
review hook, MCP stdio protocol, root coordinator socket, host-acknowledged
event stream, and pending host projection. An opt-in Codex-only live test also
called the MCP tool through the supervised app-server with a scripted Command
Validator and stored a harmless synthetic record as pending. It did not test a
real Command Validator approving target work or a Finding Validator verdict.
Production CLI/Studio modes do not yet start the candidate supervisor or
automatically run the finding projector.
