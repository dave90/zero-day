import { useMemo, useState } from "react";
import { useQueries, useQuery } from "@tanstack/react-query";
import {
  CheckCircle2,
  ChevronDown,
  CircleDot,
  Layers,
  Search,
  TimerReset,
} from "lucide-react";
import { api, resource } from "../api/client";
import type { Artifact } from "../api/types";
import { Badge, Empty, ErrorBox, Loading } from "../components/common";

type RalphTask = {
  id: string;
  priority?: number;
  title: string;
  description?: string;
  acceptanceCriteria?: string;
  status?: string;
  note?: string;
  passes?: number;
  epic_id?: string;
  depends_on?: string[];
  resource_keys?: string[];
};

type RalphEpic = {
  id: string;
  priority?: number;
  title: string;
  description?: string;
  acceptanceCriteria?: string;
};

type RalphPlan = {
  goal?: string;
  epics?: RalphEpic[];
  tasks?: RalphTask[];
};

type RalphVerdict = {
  task_id?: string;
  completed?: boolean;
  reason?: string;
};

type RalphOutcome = {
  task_id?: string;
  worker_id?: string;
  interrupted?: boolean;
  attempted?: boolean;
};

type RalphPass = {
  iteration?: number;
  phase?: string;
  task_ids?: string[];
  verdicts?: Record<string, RalphVerdict>;
  result?: { outcomes?: RalphOutcome[] } | null;
};

type TaskHistory = {
  iterations: number[];
  worker: string;
  current: boolean;
  latestReason: string;
};

function parse<T>(artifact?: Artifact): T | null {
  if (!artifact?.content) return null;
  try {
    return JSON.parse(artifact.content) as T;
  } catch {
    return null;
  }
}

function statusName(status?: string) {
  return status || "pending";
}

function phaseName(phase?: string) {
  return (phase || "planned").replaceAll("_", " ");
}

function taskStatusTone(status?: string): "olive" | "amber" | "" {
  if (status === "completed") return "olive";
  if (status === "pending" || status === "in_progress") return "amber";
  return "";
}

export function RalphPlanDashboard({
  eid,
  sid,
  artifacts,
}: {
  eid: string;
  sid?: string;
  artifacts: Artifact[];
}) {
  const [status, setStatus] = useState("all");
  const [epic, setEpic] = useState("all");
  const [priority, setPriority] = useState("all");
  const [sort, setSort] = useState("plan");
  const [search, setSearch] = useState("");
  const planArtifact = artifacts.find((a) => a.path === ".ralph/prd.json");
  const passArtifacts = artifacts
    .filter((a) => /^\.ralph\/passes\/\d+\.json$/.test(a.path))
    .sort((a, b) => a.path.localeCompare(b.path));

  const planQuery = useQuery({
    queryKey: [
      "ralph-plan",
      eid,
      sid,
      planArtifact?.id,
      planArtifact?.modified_at,
    ],
    queryFn: () =>
      api<Artifact>(resource(eid, `artifacts/${planArtifact!.id}`, sid)),
    enabled: Boolean(planArtifact),
  });
  const passQueries = useQueries({
    queries: passArtifacts.map((item) => ({
      queryKey: ["ralph-pass", eid, sid, item.id, item.modified_at],
      queryFn: () => api<Artifact>(resource(eid, `artifacts/${item.id}`, sid)),
      staleTime: item === passArtifacts.at(-1) ? 0 : Infinity,
    })),
  });

  const plan = parse<RalphPlan>(planQuery.data);
  const passes = passQueries
    .map((query) => parse<RalphPass>(query.data))
    .filter((item): item is RalphPass => Boolean(item?.iteration))
    .sort((a, b) => Number(a.iteration) - Number(b.iteration));
  const tasks = plan?.tasks || [];
  const epics = plan?.epics || [];
  const latest = passes.at(-1);
  const latestIteration =
    latest?.iteration ||
    Math.max(0, ...tasks.map((task) => Number(task.passes || 0)));
  const currentIds = new Set(latest?.task_ids || []);
  const completed = tasks.filter((task) => task.status === "completed").length;
  const open = tasks.length - completed;
  const statusCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const task of tasks)
      counts.set(
        statusName(task.status),
        (counts.get(statusName(task.status)) || 0) + 1,
      );
    return [...counts.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [tasks]);

  const history = useMemo(() => {
    const result = new Map<string, TaskHistory>();
    for (const pass of passes) {
      const iteration = Number(pass.iteration);
      const workers = new Map(
        (pass.result?.outcomes || [])
          .filter((outcome) => outcome.task_id)
          .map((outcome) => [outcome.task_id!, outcome.worker_id || ""]),
      );
      for (const taskId of pass.task_ids || []) {
        const prior = result.get(taskId) || {
          iterations: [],
          worker: "",
          current: false,
          latestReason: "",
        };
        if (!prior.iterations.includes(iteration))
          prior.iterations.push(iteration);
        prior.worker = workers.get(taskId) || prior.worker;
        const verdict = pass.verdicts?.[taskId];
        if (verdict?.reason) prior.latestReason = verdict.reason;
        result.set(taskId, prior);
      }
    }
    for (const taskId of currentIds) {
      const item = result.get(taskId);
      if (item) item.current = true;
    }
    return result;
  }, [passes, latest?.iteration]);

  const epicRows = epics.map((item) => {
    const children = tasks.filter((task) => task.epic_id === item.id);
    const done = children.filter((task) => task.status === "completed").length;
    return {
      ...item,
      tasks: children.length,
      completed: done,
      open: children.length - done,
      passes: children.reduce(
        (total, task) => total + Number(task.passes || 0),
        0,
      ),
      closed: children.length > 0 && done === children.length,
    };
  });
  const closedEpics = epicRows.filter((item) => item.closed).length;
  const priorities = [
    ...new Set(
      tasks.map((task) => task.priority).filter((value) => value !== undefined),
    ),
  ].sort((a, b) => Number(a) - Number(b));
  const iterationCount = (task: RalphTask) =>
    history.get(task.id)?.iterations.length || Number(task.passes || 0);
  const filtered = tasks
    .filter((task) => {
      const state = statusName(task.status);
      const matchesStatus =
        status === "all" ||
        (status === "open" ? state !== "completed" : state === status);
      return (
        matchesStatus &&
        (epic === "all" || task.epic_id === epic) &&
        (priority === "all" || String(task.priority) === priority) &&
        JSON.stringify([task.id, task.title, task.description, task.note])
          .toLowerCase()
          .includes(search.toLowerCase())
      );
    })
    .sort((a, b) => {
      if (sort === "iterations_desc")
        return iterationCount(b) - iterationCount(a);
      if (sort === "iterations_asc")
        return iterationCount(a) - iterationCount(b);
      return tasks.indexOf(a) - tasks.indexOf(b);
    });
  const loading =
    planQuery.isPending || passQueries.some((query) => query.isPending);
  const queryError =
    planQuery.error || passQueries.find((query) => query.error)?.error;

  if (!planArtifact)
    return (
      <Empty title="No Ralph plan yet">
        <p>The dashboard appears as soon as Ralph creates its approved plan.</p>
      </Empty>
    );
  if (loading && !plan) return <Loading />;
  if (!plan)
    return (
      <ErrorBox
        error={
          queryError
            ? (queryError as Error).message
            : "The Ralph plan is not readable yet. It may be updating."
        }
      />
    );

  return (
    <section className="ralph-dashboard" aria-label="Ralph plan status">
      <ErrorBox error={queryError ? (queryError as Error).message : ""} />
      <div className="ralph-summary-grid">
        <div className="ralph-summary-card">
          <CheckCircle2 size={18} />
          <strong>{completed}</strong>
          <span>Closed tasks</span>
          <small>{open} still open</small>
        </div>
        <div className="ralph-summary-card">
          <Layers size={18} />
          <strong>{closedEpics}</strong>
          <span>Closed epics</span>
          <small>{epics.length - closedEpics} still open</small>
        </div>
        <div className="ralph-summary-card">
          <TimerReset size={18} />
          <strong>{latestIteration}</strong>
          <span>Latest iteration</span>
          <small>
            {latest?.phase
              ? phaseName(latest.phase)
              : completed === tasks.length
                ? "complete"
                : "planned"}
          </small>
        </div>
        <div className="ralph-summary-card">
          <CircleDot size={18} />
          <strong>
            {tasks.reduce((sum, task) => sum + Number(task.passes || 0), 0)}
          </strong>
          <span>Task reviews</span>
          <small>{latest?.task_ids?.length || 0} selected now</small>
        </div>
      </div>

      <div
        className="ralph-progress"
        aria-label={`${completed} of ${tasks.length} tasks closed`}
      >
        <span
          style={{
            width: `${tasks.length ? (completed / tasks.length) * 100 : 0}%`,
          }}
        />
      </div>
      <div className="row spread ralph-progress-caption">
        <span>
          {completed} of {tasks.length} tasks closed
        </span>
        <span>
          {tasks.length ? Math.round((completed / tasks.length) * 100) : 0}%
        </span>
      </div>

      {plan.goal && <p className="ralph-goal">{plan.goal}</p>}

      <div className="ralph-section-heading">
        <div>
          <div className="eyebrow">COVERAGE AREAS</div>
          <h3>Epics</h3>
        </div>
        <span className="field-help">Select an epic to filter its tasks.</span>
      </div>
      <div className="ralph-epic-grid">
        {epicRows.map((item) => (
          <button
            key={item.id}
            className={`ralph-epic-card ${epic === item.id ? "selected" : ""}`}
            aria-pressed={epic === item.id}
            onClick={() => setEpic(epic === item.id ? "all" : item.id)}
          >
            <div className="row spread">
              <code>
                {item.id} · P{item.priority ?? "—"}
              </code>
              <Badge tone={item.closed ? "olive" : "amber"}>
                {item.closed ? "closed" : "open"}
              </Badge>
            </div>
            <strong>{item.title}</strong>
            <div className="ralph-mini-progress">
              <span
                style={{
                  width: `${item.tasks ? (item.completed / item.tasks) * 100 : 0}%`,
                }}
              />
            </div>
            <small>
              {item.completed}/{item.tasks} closed · {item.open} open ·{" "}
              {item.passes} reviews
            </small>
          </button>
        ))}
      </div>

      <div className="ralph-section-heading ralph-task-heading">
        <div>
          <div className="eyebrow">EXECUTION PLAN</div>
          <h3>Tasks</h3>
        </div>
        {epic !== "all" && (
          <button className="text-button" onClick={() => setEpic("all")}>
            Clear epic filter
          </button>
        )}
      </div>
      <div className="ralph-filters">
        <div className="ralph-filter-controls">
          <div className="ralph-status-filters" aria-label="Task status filter">
            <button
              className={status === "all" ? "selected" : ""}
              onClick={() => setStatus("all")}
            >
              All {tasks.length}
            </button>
            <button
              className={status === "open" ? "selected" : ""}
              onClick={() => setStatus("open")}
            >
              Open {open}
            </button>
            {statusCounts
              .filter(([name]) => name !== "pending")
              .map(([name, count]) => (
                <button
                  key={name}
                  className={status === name ? "selected" : ""}
                  onClick={() => setStatus(name)}
                >
                  {name.replaceAll("_", " ")} {count}
                </button>
              ))}
          </div>
          <label className="ralph-select-filter">
            <span>Priority</span>
            <select
              aria-label="Filter Ralph tasks by priority"
              value={priority}
              onChange={(event) => setPriority(event.target.value)}
            >
              <option value="all">All priorities</option>
              {priorities.map((value) => (
                <option value={value} key={value}>
                  P{value}
                </option>
              ))}
            </select>
          </label>
          <label className="ralph-select-filter">
            <span>Sort</span>
            <select
              aria-label="Sort Ralph tasks"
              value={sort}
              onChange={(event) => setSort(event.target.value)}
            >
              <option value="plan">Plan order</option>
              <option value="iterations_desc">Most iterations spent</option>
              <option value="iterations_asc">Fewest iterations spent</option>
            </select>
          </label>
        </div>
        <label className="search-field">
          <Search size={14} />
          <input
            aria-label="Search Ralph tasks"
            placeholder="Search task, ID, or reviewer note"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
        </label>
      </div>

      <div className="ralph-task-list">
        {filtered.map((task) => {
          const item = history.get(task.id);
          const taskIterationCount = iterationCount(task);
          const iterationLabel = item?.iterations.length
            ? item.iterations.join(", ")
            : taskIterationCount
              ? `${taskIterationCount} reviewer passes recorded; exact snapshots unavailable`
              : "Not attempted";
          return (
            <details
              className={`ralph-task-row ${item?.current ? "current" : ""}`}
              key={task.id}
            >
              <summary>
                <div className="ralph-task-main">
                  <div className="row">
                    <code>{task.id}</code>
                    <Badge tone={taskStatusTone(task.status)}>
                      {statusName(task.status)}
                    </Badge>
                    {item?.current && (
                      <Badge>iteration {latest?.iteration}</Badge>
                    )}
                  </div>
                  <strong>{task.title}</strong>
                  <small>
                    {task.epic_id || "No epic"} · P{task.priority ?? "—"} ·{" "}
                    {task.passes || 0} reviews
                  </small>
                </div>
                <div className="ralph-task-iterations">
                  <span>
                    {taskIterationCount}{" "}
                    {taskIterationCount === 1 ? "iteration" : "iterations"}{" "}
                    spent
                  </span>
                </div>
                <ChevronDown size={16} />
              </summary>
              <div className="ralph-task-detail">
                {task.description && <p>{task.description}</p>}
                <div className="task-criteria">
                  <small>ACCEPTANCE CRITERIA</small>
                  <p>{task.acceptanceCriteria || "No criteria recorded"}</p>
                </div>
                <div className="ralph-task-meta">
                  <span>
                    <small>Iterations</small>
                    {iterationLabel}
                  </span>
                  <span>
                    <small>Latest worker</small>
                    {item?.worker ||
                      (item?.current
                        ? `worker-${(latest?.task_ids || []).indexOf(task.id) + 1}`
                        : "—")}
                  </span>
                  <span>
                    <small>Dependencies</small>
                    {task.depends_on?.join(", ") || "None"}
                  </span>
                  <span>
                    <small>Resource locks</small>
                    {task.resource_keys?.join(", ") || "None"}
                  </span>
                </div>
                {(task.note || item?.latestReason) && (
                  <div className="notice">
                    <strong>Latest reviewer decision</strong>
                    <p>{task.note || item?.latestReason}</p>
                  </div>
                )}
              </div>
            </details>
          );
        })}
        {!filtered.length && (
          <Empty title="No matching tasks">
            <p>Change the status, epic, or search filter.</p>
          </Empty>
        )}
      </div>

      {passes.length > 0 && (
        <div className="ralph-iteration-history">
          <div className="ralph-section-heading">
            <div>
              <div className="eyebrow">RUN HISTORY</div>
              <h3>Iterations</h3>
            </div>
          </div>
          {[...passes].reverse().map((pass) => {
            const verdicts = Object.values(pass.verdicts || {});
            return (
              <div className="ralph-iteration-row" key={pass.iteration}>
                <strong>Iteration {pass.iteration}</strong>
                <Badge tone={pass.phase === "snapshotted" ? "olive" : "amber"}>
                  {phaseName(pass.phase)}
                </Badge>
                <span>{pass.task_ids?.length || 0} selected</span>
                <span>
                  {verdicts.filter((verdict) => verdict.completed).length}{" "}
                  closed
                </span>
                <code>{(pass.task_ids || []).join(", ")}</code>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
