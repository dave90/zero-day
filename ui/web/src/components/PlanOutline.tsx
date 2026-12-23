type Task = {
  id?: string;
  title?: string;
  description?: string;
  acceptanceCriteria?: string;
  acceptance_criteria?: string[];
  surface_ids?: string[];
  status?: string;
  priority?: number;
  passes?: number;
  note?: string;
  epic_id?: string;
};
export function PlanOutline({ plan, previous }: {
  plan: Record<string, unknown>;
  previous?: Record<string, unknown> | null;
}) {
  const tasks = (Array.isArray(plan.tasks) ? plan.tasks : []) as Task[],
    epics = (Array.isArray(plan.epics) ? plan.epics : []) as Task[];
  const priorTasks = (Array.isArray(previous?.tasks) ? previous.tasks : []) as Task[];
  const priorEpics = (Array.isArray(previous?.epics) ? previous.epics : []) as Task[];
  const surfaceChanges = (key: "inventory" | "gaps") => {
    const current = (Array.isArray(plan[key]) ? plan[key] : []) as Task[];
    const prior = (Array.isArray(previous?.[key]) ? previous[key] : []) as Task[];
    return [
      ...current.filter((item) => !prior.some((old) => old.id === item.id))
        .map((item) => `Added ${key} item: ${item.description || item.id}`),
      ...prior.filter((item) => !current.some((now) => now.id === item.id))
        .map((item) => `Removed ${key} item: ${item.description || item.id}`),
      ...current.filter((item) => {
        const old = prior.find((entry) => entry.id === item.id);
        return old && JSON.stringify(old) !== JSON.stringify(item);
      }).map((item) => `Changed ${key} item: ${item.description || item.id}`),
    ];
  };
  const changes = previous ? [
    ...(previous.goal !== plan.goal ? ["Changed goal"] : []),
    ...epics.filter((epic) => !priorEpics.some((item) => item.id === epic.id))
      .map((epic) => `Added area: ${epic.title}`),
    ...priorEpics.filter((epic) => !epics.some((item) => item.id === epic.id))
      .map((epic) => `Removed area: ${epic.title}`),
    ...epics.filter((epic) => {
      const prior = priorEpics.find((item) => item.id === epic.id);
      return prior && JSON.stringify(prior) !== JSON.stringify(epic);
    }).map((epic) => `Changed area: ${epic.title}`),
    ...surfaceChanges("inventory"),
    ...surfaceChanges("gaps"),
    ...tasks.filter((task) => !priorTasks.some((item) => item.id === task.id))
      .map((task) => `Added task: ${task.title}`),
    ...priorTasks.filter((task) => !tasks.some((item) => item.id === task.id))
      .map((task) => `Removed task: ${task.title}`),
    ...tasks.filter((task) => {
      const prior = priorTasks.find((item) => item.id === task.id);
      return prior && JSON.stringify(prior) !== JSON.stringify(task);
    }).map((task) => `Changed task: ${task.title}`),
  ] : [];
  return (
    <div className="plan-outline">
      {previous && <div className="notice">
        <strong>Changes from approved plan</strong>
        <ul>{(changes.length ? changes : [JSON.stringify(previous) === JSON.stringify(plan)
          ? "No plan changes" : "Other plan details changed"]).map((change) =>
          <li key={change}>{change}</li>)}</ul>
      </div>}
      {typeof plan.goal === "string" && (
        <p className="plan-goal">{plan.goal}</p>
      )}
      {epics.length > 0 && (
        <div className="plan-epics">
          {epics.map((e) => (
            <div className="plan-epic" key={e.id}>
              <small>
                {e.id} · priority {e.priority}
              </small>
              <h3>{e.title}</h3>
              <p>{e.description}</p>
              {(e.acceptanceCriteria || e.acceptance_criteria) && (
                <p className="field-help">Coverage: {e.acceptanceCriteria ||
                  e.acceptance_criteria?.join("; ")}</p>
              )}
            </div>
          ))}
        </div>
      )}
      {tasks.map((t) => (
        <article className="plan-task" key={t.id}>
          <div className="row spread">
            <code>
              {t.id} · P{t.priority ?? "—"}
            </code>
            <span
              className={"badge " + (t.status === "completed" ? "olive" : "")}
            >
              {t.status || "pending"}
            </span>
          </div>
          <h3>{t.title}</h3>
          {t.description && <p>{t.description}</p>}
          <div className="task-criteria">
            <small>ACCEPTANCE CRITERIA</small>
            <p>{t.acceptanceCriteria || t.acceptance_criteria?.join("; ") ||
              "No criteria recorded"}</p>
          </div>
          <div className="row spread field-help">
            <span>{t.epic_id || "Independent task"}</span>
            <span>{t.surface_ids?.length ? `${t.surface_ids.length} surfaces` :
              `${t.passes || 0} passes`}</span>
          </div>
          {t.note && <div className="notice">Reviewer: {t.note}</div>}
        </article>
      ))}
      {Array.isArray(plan.inventory) && <p className="field-help">
        {(plan.inventory as unknown[]).length} observed surface items mapped to app areas.
      </p>}
      {Array.isArray(plan.gaps) && (plan.gaps as unknown[]).length > 0 &&
        <p className="field-help">{(plan.gaps as unknown[]).length} areas remain to enumerate;
          their tasks are included above.</p>}
      <p className="field-help">
        Completion is the independent reviewer’s judgement. A completed coverage
        task does not imply a confirmed vulnerability.
      </p>
    </div>
  );
}
