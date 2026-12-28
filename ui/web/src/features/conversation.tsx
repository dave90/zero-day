import { useLayoutEffect, useRef, useState } from "react";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { useNavigate } from "react-router-dom";
import {
  ArrowUp,
  ArrowUpRight,
  Square,
  Paperclip,
  SlidersHorizontal,
  ChevronDown,
  ShieldCheck,
  Terminal,
  CornerDownLeft,
  Layers,
  FileText,
  X,
} from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { uploadFile, action, api, key } from "../api/client";
import type {
  Attack,
  Config,
  Session,
  Tool,
  Message,
} from "../api/types";
import { saveViewState, useViewState } from "../api/view-state";
import { RuntimeProgress } from "../components/RuntimeProgress";
import { nativeRunError } from "../components/NativeRunSelector";
import { runtimeStatus } from "../api/runtime-status";
import {
  Badge,
  ErrorBox,
  displayTime,
  modeName,
  active,
} from "../components/common";
export function ToolActivityGroup({ tools }: { tools: Tool[] }) {
  const [open, setOpen] = useState(false);
  if (!tools.length) return null;
  const running = tools.filter((t) => t.state === "tool_running");
  return (
    <div className="tool-group">
      <button
        className="tool-group-heading"
        onClick={() => setOpen(!open)}
        aria-expanded={open}
      >
        <Terminal size={15} />
        <span>
          {running.length
            ? `${running.length} tool${running.length === 1 ? "" : "s"} running`
            : `${tools.length} tool activities`}
        </span>
        <span className="secondary">
          {!running.length ? "Inspect execution" : ""}
        </span>
        <ChevronDown size={14} className={open ? "rotated" : ""} />
      </button>
      {open && (
        <div className="tool-group-body">
          {tools.map((t) => (
            <details key={t.call_id} className="tool-row">
              <summary>
                <code>{t.tool}</code>
                <span>{t.actor_id}</span>
                <Badge
                  tone={
                    t.ok === false
                      ? "red"
                      : t.state === "tool_running"
                        ? "olive"
                        : ""
                  }
                >
                  {t.state === "tool_interrupted"
                    ? "Interrupted"
                    : t.state === "tool_running"
                      ? "Executing"
                      : t.state === "tool_proposal"
                        ? "Proposed"
                        : t.ok
                          ? "Completed"
                          : "Failed"}
                </Badge>
              </summary>
              {t.args && <pre>{JSON.stringify(t.args, null, 2)}</pre>}
              {t.output && <pre>{t.output}</pre>}
            </details>
          ))}
        </div>
      )}
    </div>
  );
}
export function AssistantMessageBody({ text }: { text: string }) {
  return (
    <div className="markdown">
      <Markdown remarkPlugins={[remarkGfm]} skipHtml>{text}</Markdown>
    </div>
  );
}
export function Conversation({
  attack,
  session,
  connected = false,
  history = [],
  config,
  draft,
  onDraft,
  onConfigure,
  onOpenFindings,
  onStarted,
  onError,
}: {
  attack: Attack;
  session?: Session;
  connected?: boolean;
  history?: Message[];
  config: Config;
  draft: string;
  onDraft: (s: string) => void;
  onConfigure: () => void;
  onOpenFindings: () => void;
  onStarted: (sid: string) => void;
  onError: (s: string) => void;
}) {
  const navigate = useNavigate();
  const [dismissedWarning, setDismissedWarning] = useViewState<{
    sessionId?: string;
    warning: string;
  } | null>(`${attack.id}.dismissed-warning`, null);
  const client = useQueryClient(),
    [sending, setSending] = useState(false),
    [outgoing, setOutgoing] = useState<{
      text: string;
      sessionId?: string;
      existingCount: number;
    } | null>(null),
    [note, setNote] = useState(""),
    [newGoal, setNewGoal] = useState(false);
  const scroll = useRef<HTMLDivElement>(null),
    follow = useRef(true),
    input = useRef<HTMLTextAreaElement>(null),
    programmatic = useRef(false),
    userScrolled = useRef(false);
  const state = session?.snapshot,
    nativeSession = session?.runtime === "native_codex",
    nativeSwarm = nativeSession && session?.config.execution_mode === "swarm",
    nativeConversational = nativeSession && ["c", "swarm"].includes(String(session?.config.execution_mode)),
    nextPinnedRoutes = attack.target_routes ?? session?.target_routes ?? [],
    nextConfig: Config = config,
    pending = Object.values(state?.interactions || {}),
    findingRecords = Object.values(state?.findings || {}),
    validatedFindings = findingRecords.filter((f) =>
      f.verdict === "confirmed" || f.verdict === "rejected").length,
    messages = [...history, ...(state?.messages || [])].filter(
      (m) =>
        [
          "orchestrator",
          "pentest",
          "lead",
          "analyzer",
          "analyzer_validator",
          "swarm_summarizer",
        ].includes(m.actor) || m.role === "user" ||
        nativeSession,
    );
  const outgoingVisible = outgoing && (
    outgoing.sessionId !== session?.id ||
    (state?.messages.filter((m) => m.role === "user" && m.text === outgoing.text)
      .length || 0) <= outgoing.existingCount
  );
  const live = active(state?.lifecycle),
    stopping = state?.lifecycle === "stopping",
    interruptedNative = nativeSession && state?.lifecycle === "interrupted",
    incompleteSwarm = nativeSwarm && !live &&
      session?.id === attack.session_id &&
      !!state?.swarm_board && state.swarm_board.approved_revision !== null &&
      state.swarm_board.phase !== "complete",
    resumeSwarm = incompleteSwarm && !newGoal &&
      nextConfig.execution_mode === "swarm",
    working = live && state?.lifecycle !== "idle",
    hasOutstandingWork =
      working || runtimeStatus(state).running || pending.length > 0,
    composerConfig = live || resumeSwarm ? session?.config || config : nextConfig,
    configuredModel = composerConfig.model || "Account default",
    composerModel = String(live
      ? state?.effective.model || configuredModel : configuredModel);
  // Older saved sessions copied the full assessment into the warning field.
  const runWarning = state?.warning && nativeSession &&
    session?.config.execution_mode === "c" &&
    ["idle", "closed"].includes(state.lifecycle) && state.effective.outcome === "incomplete"
    ? "Assessment incomplete: some checks or findings remain unresolved. See the report above for details."
    : state?.warning;
  useLayoutEffect(() => {
    if ((messages.length > 0 || outgoingVisible) && follow.current && scroll.current) {
      programmatic.current = true;
      scroll.current.scrollTop = scroll.current.scrollHeight;
      const frame = requestAnimationFrame(() => {
        if (follow.current && scroll.current)
          scroll.current.scrollTop = scroll.current.scrollHeight;
        programmatic.current = false;
      });
      return () => cancelAnimationFrame(frame);
    }
  }, [state?.seq, messages.length, pending.length, outgoingVisible]);
  async function send() {
    if (!draft.trim() || sending || stopping) return;
    if (nativeSession && live && !nativeConversational) {
      setNote("This native session accepts one goal. Start another session explicitly to continue.");
      return;
    }
    const shortcut = draft.trim().toLowerCase();
    const targets: Record<string, string> = {
      "/scope": "workspace?section=Scope%20context",
      "/findings": "findings",
      "/show-rejected": "findings",
      "/agents": "agents",
      "/running": "agents",
      "/work": "workspace?section=Swarm%20coordination",
      "/messages": "workspace?section=Swarm%20coordination",
      "/groups": "workspace?section=Swarm%20coordination",
      "/history": "workspace?section=Runs%20%26%20snapshots",
    };
    if (targets[shortcut]) {
      if (shortcut === "/show-rejected")
        saveViewState(attack.id + ".findings.filter", "rejected");
      onDraft("");
      navigate(`/attacks/${attack.id}/${targets[shortcut]}`);
      return;
    }
    if (shortcut === "/mode") {
      onDraft("");
      onConfigure();
      return;
    }
    if (shortcut === "/help") {
      onDraft("");
      setNote(
        "Shortcuts: /scope · /findings · /show-rejected · /agents · /work · /messages · /groups · /history · /mode",
      );
      return;
    }
    if (!live && !resumeSwarm && nativeRunError(nextConfig, nextPinnedRoutes.join("\n"))) {
      onError(nativeRunError(nextConfig, nextPinnedRoutes.join("\n")));
      return;
    }
    onError("");
    setSending(true);
    setOutgoing({
      text: draft,
      sessionId: live ? session?.id : undefined,
      existingCount: state?.messages.filter(
        (m) => m.role === "user" && m.text === draft,
      ).length || 0,
    });
    setNote("");
    try {
      if (resumeSwarm && session) {
        await action(session.id, "resume", { text: draft });
        onStarted(session.id);
        client.invalidateQueries({ queryKey: ["session", session.id] });
        client.invalidateQueries({ queryKey: ["attacks"] });
        client.invalidateQueries({ queryKey: ["attack", attack.id] });
        setNote("Continuing the saved Swarm plan and open tasks.");
      } else if (live && session) {
        const result = await action<{ outcome: string }>(
          session.id,
          "messages",
          { text: draft },
        );
        setNote(
          result.outcome === "queued"
            ? "Guidance queued for the agent. In-flight tools continue."
            : "Message accepted.",
        );
      } else {
        const r = await api<{ session_id: string }>(
          `/engagements/${attack.id}/sessions`,
          "POST",
          {
            config: { ...nextConfig, goal: draft },
            continue_previous: !!nativeSession,
            start_new_goal: incompleteSwarm,
            target_routes: nextPinnedRoutes,
            idempotency_key: key(),
          },
        );
        setOutgoing({ text: draft, sessionId: r.session_id, existingCount: 0 });
        onStarted(r.session_id);
        client.invalidateQueries({ queryKey: ["attacks"] });
        client.invalidateQueries({ queryKey: ["attack", attack.id] });
      }
      onDraft("");
    } catch (e) {
      setOutgoing(null);
      onError((e as Error).message);
    } finally {
      setSending(false);
    }
  }
  async function attach(files: FileList | null) {
    if (!files) return;
    try {
      for (const f of Array.from(files)) {
        await uploadFile(attack.id, f);
      }
      setNote("Context files saved to this engagement.");
      client.invalidateQueries({ queryKey: ["artifacts"] });
    } catch (e) {
      onError((e as Error).message);
    }
  }
  return (
    <div className="conversation-view">
      <div
        className="conversation-scroll"
        ref={scroll}
        onWheel={(e) => {
          userScrolled.current = true;
          if (e.deltaY < 0) follow.current = false;
        }}
        onTouchStart={() => { userScrolled.current = true; }}
        onPointerDown={() => { userScrolled.current = true; }}
        onScroll={() => {
          const el = scroll.current;
          if (el && userScrolled.current && !programmatic.current)
            follow.current =
              el.scrollHeight - el.scrollTop - el.clientHeight < 100;
        }}
      >
        <div className="conversation-inner">
          {!messages.length ? (
            <div className="conversation-welcome">
              <div className="welcome-mark">✳</div>
              <div className="eyebrow">
                A CLEAR QUESTION. A THOROUGH INVESTIGATION.
              </div>
              <h2>What should we look into?</h2>
              <p>
                Give Zero a goal. It will investigate, coordinate specialist
                agents, and independently validate what it finds.
              </p>
              <div className="suggestions">
                {[
                  "Map the attack surface and identify promising entry points.",
                  "Investigate access control and authorization boundaries.",
                  "Review authentication and session handling.",
                ].map((s, i) => (
                  <button
                    key={s}
                    onClick={() => {
                      onDraft(s);
                      input.current?.focus();
                    }}
                  >
                    <span>0{i + 1}</span>
                    {s}
                    <ArrowUp size={14} />
                  </button>
                ))}
              </div>
              <div className="context-ready">
                <FileText size={14} /> pentest.md · revision{" "}
                {attack.context_revision}
                <span>Ready for the next session</span>
              </div>
            </div>
          ) : (
            messages.map((m) =>
              m.role === "user" ? (
                <div className="user-message" key={m.id}>
                  <div className="message-meta">
                    <span>You</span>
                    <time>{displayTime(m.timestamp)}</time>
                  </div>
                  <div className="user-message-text">{m.text}</div>
                </div>
              ) : (
                <article className="agent-message" key={m.id}>
                  <div className="message-meta">
                    <span className="zero-avatar">✳</span>
                    <strong>
                      {m.actor === "orchestrator" || m.actor === "pentest"
                        ? "Zero"
                        : m.actor.replaceAll("_", " ")}
                    </strong>
                    <time>{displayTime(m.timestamp)}</time>
                    {!m.complete && (
                      <span className="stream-label">Writing</span>
                    )}
                  </div>
                  <AssistantMessageBody text={m.text} />
                </article>
              ),
            )
          )}
          <ToolActivityGroup tools={Object.values(state?.tools || {})} />
          {findingRecords.length > 0 && (
            <button className="finding-summary-card" onClick={onOpenFindings}>
              <span className="finding-icon">
                <ShieldCheck size={20} />
              </span>
              <div>
                <strong>
                  {hasOutstandingWork
                    ? "Findings collected so far"
                    : "Evidence ready for review"}
                </strong>
                <p>
                  {findingRecords.length} finding records · {validatedFindings} independent{" "}
                  {validatedFindings === 1 ? "verdict" : "verdicts"} ·{" "}
                  {findingRecords.length - validatedFindings} pending
                </p>
              </div>
              <ArrowUpRight size={17} />
            </button>
          )}
          {state && (
            <RuntimeProgress
              state={state}
              connected={connected}
            />
          )}
          {state && runWarning && !(dismissedWarning?.sessionId === session?.id &&
            dismissedWarning?.warning === state.warning) && (
            <div className="notice amber run-warning" role="status">
              <span>Run warning: {runWarning}</span>
              <button
                type="button"
                className="icon-button"
                aria-label="Dismiss run warning"
                onClick={() => setDismissedWarning({
                  sessionId: session?.id,
                  warning: state.warning,
                })}
              >
                <X size={16} />
              </button>
            </div>
          )}
          {outgoingVisible && (
            <div className="user-message pending-message" role="status">
              <div className="message-meta">
                <span>You</span>
                <span>Sending…</span>
              </div>
              <div className="user-message-text">{outgoing.text}</div>
            </div>
          )}
          <ErrorBox error={state?.error} />
        </div>
      </div>
      <div className="composer-wrap">
        <div className="composer">
          <textarea
            ref={input}
            aria-label="Assessment goal or message"
            disabled={sending || stopping || (nativeSession && live && !nativeConversational)}
            value={sending ? "" : draft}
            onChange={(e) => onDraft(e.target.value)}
            onKeyDown={(e) => {
              if (
                e.key === "Enter" &&
                !e.shiftKey &&
                !e.nativeEvent.isComposing
              ) {
                e.preventDefault();
                send();
              }
            }}
            placeholder={
              live
                ? "Guide the assessment, ask a question…"
                : "Describe your assessment goal…"
            }
            rows={2}
          />
          <div className="composer-toolbar">
            <div className="row">
              <label
                className="icon-button file-label"
                title="Attach context files"
              >
                <Paperclip size={17} />
                <span className="sr-only">Attach context files</span>
                <input
                  type="file"
                  multiple
                  onChange={(e) => attach(e.target.files)}
                />
              </label>
              <button className="composer-config" onClick={onConfigure}>
                <Layers size={14} />
                {modeName(composerConfig)}
                <ChevronDown size={12} />
              </button>
              <span className="composer-divider" />
              <button className="composer-config" onClick={onConfigure}>
                {String(composerConfig.backend || "codex")}
                <span className="model-default">
                  {" "}
                  ·{" "}
                  {composerModel}
                  {(!live || nativeSession) &&
                    composerConfig.native_daybreak_blue &&
                    <span className="model-default"> · Daybreak Blue</span>}
                </span>
              </button>
            </div>
            <div className="row">
              <button
                className="icon-button"
                aria-label="Configure run"
                onClick={onConfigure}
              >
                <SlidersHorizontal size={16} />
              </button>
              {working && session && (
                <button
                  className="icon-button stop-button"
                  aria-label="Stop current turn"
                  onClick={async () => {
                    try {
                      const r = await action<{ cancelled: boolean }>(
                        session.id,
                        "cancel-turn",
                      );
                      setNote(
                        r.cancelled
                          ? "Turn cancellation requested. Other work may continue."
                          : "No model turn is currently cancellable. Running tools may continue.",
                      );
                    } catch (e) {
                      onError((e as Error).message);
                    }
                  }}
                >
                  <Square size={13} />
                </button>
              )}
              <button
                className="send-button"
                aria-label={resumeSwarm ? "Continue Swarm plan" :
                  stopping ? "Recovering session" :
                  interruptedNative ? "Continue conversation" :
                  live ? "Send message" : "Start assessment"}
                disabled={
                  (nativeSession && live && !nativeConversational) ||
                  (!live && !resumeSwarm &&
                    !!nativeRunError(nextConfig, nextPinnedRoutes.join("\n"))) ||
                  !draft.trim() ||
                  sending ||
                  stopping ||
                  pending.some((p) => p.kind === "plan_checkpoint")
                }
                onClick={send}
              >
                {sending ? (
                  <span className="working-dot" />
                ) : (
                  <ArrowUp size={18} />
                )}
              </button>
            </div>
          </div>
        </div>
        <div className="composer-note">
          <span>
            {note ||
              (stopping
                ? "Finishing session cleanup. Your draft is saved; you can send it when cleanup finishes."
                : interruptedNative && !resumeSwarm
                  ? "Your conversation and evidence are saved. Send a message to continue with a new runtime."
                : nativeSession && live
                ? nativeSwarm
                  ? "Guide the Swarm lead or ask for board status. Plan edits require review."
                  : nativeConversational
                    ? "Send a goal or question to the lead. In-flight work continues."
                  : "Frozen scope and network routing apply to native actions. This session accepts one goal."
                : resumeSwarm
                  ? "Continue the saved Swarm plan and its open tasks."
                  : "The next goal starts a new run with the saved scope and target connection.")}
          </span>
          {incompleteSwarm && <button type="button" className="text-button"
            onClick={() => setNewGoal(!newGoal)}>
            {newGoal ? "Continue saved plan" : "Start a new goal"}
          </button>}
          <span>
            <CornerDownLeft size={11} /> to send · Shift + Enter for newline
          </span>
        </div>
      </div>
    </div>
  );
}
