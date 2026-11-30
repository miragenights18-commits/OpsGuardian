import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import type {
  AuditEvent,
  AuditStreamData,
  ErrorResponse,
  EventsResponse,
  Incident,
  IncidentDetailResponse,
  IncidentsResponse,
  PublicControlResponse,
  PublicRearmResponse,
  SessionResponse,
  StatusResponse,
} from "./types/api";

type StreamState = "DISCONNECTED" | "CONNECTING" | "CONNECTED" | "STALE" | "SESSION_EXPIRED";

async function readApiError(resp: Response): Promise<string> {
  try {
    const data = (await resp.json()) as Partial<ErrorResponse>;
    if (data?.error?.code) {
      return `${resp.status} ${data.error.code}: ${data.error.message}`;
    }
  } catch {
    // ignore parse failures on non-JSON error responses
  }
  return `HTTP ${resp.status}`;
}

export default function App() {
  const [authChecked, setAuthChecked] = useState(false);
  const [csrfToken, setCsrfToken] = useState<string | null>(null);
  const [loginSecret, setLoginSecret] = useState("");
  const [loginBusy, setLoginBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<IncidentDetailResponse | null>(null);
  const [timeline, setTimeline] = useState<AuditEvent[]>([]);
  const [streamState, setStreamState] = useState<StreamState>("DISCONNECTED");
  const [apiError, setApiError] = useState<string | null>(null);

  const [stopPending, setStopPending] = useState(false);
  const [resetConfirmed, setResetConfirmed] = useState(false);
  const [resetPending, setResetPending] = useState(false);
  const [rearmConfirmed, setRearmConfirmed] = useState(false);
  const [rearmPending, setRearmPending] = useState(false);
  const [controlNotice, setControlNotice] = useState<string | null>(null);

  const lastSeqRef = useRef<number>(0);
  const selectedIdRef = useRef<string | null>(null);
  selectedIdRef.current = selectedId;

  const handleUnauthorized = useCallback(() => {
    setCsrfToken(null);
    setStreamState("SESSION_EXPIRED");
  }, []);

  const loadSnapshot = useCallback(async () => {
    try {
      const [statusResp, incResp] = await Promise.all([
        fetch("/api/v1/status", { credentials: "same-origin" }),
        fetch("/api/v1/incidents?limit=50", { credentials: "same-origin" }),
      ]);
      if (statusResp.status === 401 || incResp.status === 401) {
        handleUnauthorized();
        return null;
      }
      if (!statusResp.ok) {
        setApiError(await readApiError(statusResp));
        return null;
      }
      if (!incResp.ok) {
        setApiError(await readApiError(incResp));
        return null;
      }
      const nextStatus = (await statusResp.json()) as StatusResponse;
      const nextInc = (await incResp.json()) as IncidentsResponse;
      setStatus(nextStatus);
      setIncidents(nextInc.items);
      setApiError(null);
      lastSeqRef.current = Math.max(lastSeqRef.current, nextStatus.last_event_sequence);
      if (!selectedIdRef.current) {
        const pick = nextStatus.active_incident_id ?? nextInc.items[0]?.id ?? null;
        if (pick) setSelectedId(pick);
      }
      return nextStatus;
    } catch {
      setApiError("Backend connection unavailable");
      setStreamState("STALE");
      return null;
    }
  }, [handleUnauthorized]);

  const loadIncident = useCallback(
    async (incidentId: string) => {
      try {
        const [detResp, evResp] = await Promise.all([
          fetch(`/api/v1/incidents/${incidentId}`, { credentials: "same-origin" }),
          fetch(`/api/v1/incidents/${incidentId}/events?after=0&limit=500`, {
            credentials: "same-origin",
          }),
        ]);
        if (detResp.status === 401 || evResp.status === 401) {
          handleUnauthorized();
          return;
        }
        if (!detResp.ok) {
          setApiError(await readApiError(detResp));
          return;
        }
        if (!evResp.ok) {
          setApiError(await readApiError(evResp));
          return;
        }
        const det = (await detResp.json()) as IncidentDetailResponse;
        const evs = (await evResp.json()) as EventsResponse;
        setDetail(det);
        setTimeline(evs.items);
        setApiError(null);
      } catch {
        setApiError("Failed to fetch incident detail");
      }
    },
    [handleUnauthorized]
  );

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const resp = await fetch("/api/v1/session", { credentials: "same-origin" });
        if (!cancelled && resp.ok) {
          const data = (await resp.json()) as SessionResponse;
          setCsrfToken(data.csrf_token);
        }
      } catch {
        // leave unauthenticated
      } finally {
        if (!cancelled) setAuthChecked(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!selectedId || !csrfToken) {
      setDetail(null);
      setTimeline([]);
      return;
    }
    void loadIncident(selectedId);
  }, [selectedId, csrfToken, loadIncident]);

  useEffect(() => {
    if (!csrfToken) return;
    let active = true;
    let source: EventSource | null = null;
    let timer: number | null = null;
    let backoffMs = 500;

    const connect = (afterSeq: number) => {
      if (!active) return;
      setStreamState("CONNECTING");
      source = new EventSource(`/api/v1/events?after=${afterSeq}`, {
        withCredentials: true,
      });
      source.onopen = () => {
        if (!active) return;
        backoffMs = 500;
        setStreamState("CONNECTED");
      };
      source.addEventListener("audit", (msg: MessageEvent<string>) => {
        if (!active) return;
        try {
          const parsed = JSON.parse(msg.data) as AuditStreamData;
          const ev = parsed.event;
          if (ev.sequence <= lastSeqRef.current) return;
          lastSeqRef.current = ev.sequence;
          if (ev.incident_id && ev.incident_id === selectedIdRef.current) {
            setTimeline((prev) =>
              prev.some((x) => x.sequence === ev.sequence) ? prev : [...prev, ev]
            );
            void loadIncident(ev.incident_id);
          }
          void loadSnapshot();
        } catch {
          // ignore malformed SSE data frame
        }
      });
      source.onerror = () => {
        if (!active) return;
        source?.close();
        source = null;
        setStreamState("STALE");
        const delay = backoffMs;
        backoffMs = Math.min(8000, backoffMs * 2);
        timer = window.setTimeout(async () => {
          const resp = await fetch("/api/v1/session", { credentials: "same-origin" });
          if (resp.status === 401) {
            handleUnauthorized();
            return;
          }
          await loadSnapshot();
          connect(lastSeqRef.current);
        }, delay);
      };
    };

    (async () => {
      const snap = await loadSnapshot();
      if (active && snap) {
        connect(snap.last_event_sequence);
      }
    })();

    return () => {
      active = false;
      source?.close();
      if (timer !== null) window.clearTimeout(timer);
    };
  }, [csrfToken, handleUnauthorized, loadIncident, loadSnapshot]);

  async function onLogin(e: FormEvent) {
    e.preventDefault();
    const secret = loginSecret;
    setLoginSecret("");
    setLoginBusy(true);
    setAuthError(null);
    try {
      const resp = await fetch("/api/v1/session", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ operator_secret: secret }),
      });
      if (!resp.ok) {
        setAuthError(await readApiError(resp));
        return;
      }
      const data = (await resp.json()) as SessionResponse;
      setCsrfToken(data.csrf_token);
    } catch {
      setAuthError("Unable to reach loopback API");
    } finally {
      setLoginBusy(false);
    }
  }

  async function onLogout() {
    if (!csrfToken) return;
    await fetch("/api/v1/session/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-CSRF-Token": csrfToken },
    });
    setCsrfToken(null);
    setStatus(null);
    setIncidents([]);
    setDetail(null);
    setTimeline([]);
    setStreamState("DISCONNECTED");
  }

  async function onStop() {
    if (!csrfToken) return;
    setStopPending(true);
    setControlNotice(null);
    try {
      const resp = await fetch("/api/v1/control/stop", {
        method: "POST",
        credentials: "same-origin",
        headers: { "X-CSRF-Token": csrfToken },
      });
      if (resp.status === 401) {
        handleUnauthorized();
        return;
      }
      if (!resp.ok) {
        setControlNotice(await readApiError(resp));
        return;
      }
      const data = (await resp.json()) as PublicControlResponse;
      setControlNotice(`STOP state: ${data.control.snapshot.state}`);
      await loadSnapshot();
    } finally {
      setStopPending(false);
    }
  }

  async function onReset() {
    if (!csrfToken || !resetConfirmed || status?.control.kind !== "available") return;
    setResetPending(true);
    setControlNotice(null);
    try {
      const resp = await fetch("/api/v1/control/reset", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify({
          expected_generation: status.control.snapshot.generation,
          confirm: true,
        }),
      });
      if (resp.status === 401) {
        handleUnauthorized();
        return;
      }
      if (!resp.ok) {
        setControlNotice(await readApiError(resp));
        return;
      }
      const data = (await resp.json()) as PublicControlResponse;
      setResetConfirmed(false);
      setControlNotice(`RESET committed: ${data.control.snapshot.state} (gen ${data.control.snapshot.generation})`);
      await loadSnapshot();
    } finally {
      setResetPending(false);
    }
  }

  async function onRearm() {
    if (
      !csrfToken ||
      !rearmConfirmed ||
      status?.control.kind !== "available" ||
      !detail
    ) {
      return;
    }
    setRearmPending(true);
    setControlNotice(null);
    try {
      const resp = await fetch("/api/v1/control/rearm", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify({
          expected_generation: status.control.snapshot.generation,
          confirm: true,
          target_id: "orders-lab",
          expected_episode_id: detail.incident.episode_id,
        }),
      });
      if (resp.status === 401) {
        handleUnauthorized();
        return;
      }
      if (!resp.ok) {
        setControlNotice(await readApiError(resp));
        return;
      }
      const data = (await resp.json()) as PublicRearmResponse;
      setRearmConfirmed(false);
      setControlNotice(`REARM committed: new episode ${data.episode_id}`);
      await loadSnapshot();
    } finally {
      setRearmPending(false);
    }
  }

  if (!authChecked) {
    return (
      <div className="app-shell">
        <p className="muted">Checking operator session...</p>
      </div>
    );
  }

  if (!csrfToken) {
    return (
      <div className="app-shell">
        <div className="card" style={{ maxWidth: 420, margin: "40px auto" }}>
          <h2>OpsGuardian Operator Sign-In</h2>
          <p className="muted">
            Same-origin loopback session. Enter the local operator secret; credentials stay in HttpOnly cookies and in-memory CSRF state.
          </p>
          {authError && <div className="banner error">{authError}</div>}
          <form onSubmit={onLogin} className="controls-row" style={{ flexDirection: "column", alignItems: "stretch" }}>
            <input
              type="password"
              value={loginSecret}
              onChange={(e) => setLoginSecret(e.target.value)}
              placeholder="Operator login secret"
              autoComplete="current-password"
              required
            />
            <button type="submit" disabled={loginBusy || loginSecret.length === 0}>
              {loginBusy ? "Signing in..." : "Sign in"}
            </button>
          </form>
        </div>
      </div>
    );
  }

  const ctrlSnap = status?.control.kind === "available" ? status.control.snapshot : null;
  const ctrlBadgeClass =
    ctrlSnap?.state === "RUNNING"
      ? "ok"
      : ctrlSnap?.state === "STOPPING"
        ? "warn"
        : "bad";

  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <h1>OpsGuardian Operator Console</h1>
          <span className="muted">Target: orders-lab | Schema 2.3</span>
        </div>
        <div className="badges">
          {status && (
            <span className={`badge ${status.mode === "TEST" ? "info" : "warn"}`}>
              MODE: {status.mode}
            </span>
          )}
          <span className={`badge ${status?.runner_reachable ? "ok" : "bad"}`}>
            BROKER: {status?.runner_reachable ? "REACHABLE" : "UNAVAILABLE"}
          </span>
          {ctrlSnap && (
            <span className={`badge ${ctrlBadgeClass}`}>
              CONTROL: {ctrlSnap.state} (gen {ctrlSnap.generation})
            </span>
          )}
          <span className={`badge ${streamState === "CONNECTED" ? "ok" : "warn"}`}>
            SSE: {streamState}
          </span>
          <button type="button" onClick={() => void loadSnapshot()}>
            Refresh
          </button>
          <button type="button" onClick={() => void onLogout()}>
            Sign out
          </button>
        </div>
      </header>

      {apiError && <div className="banner error">{apiError}</div>}
      {streamState === "STALE" && (
        <div className="banner warn">
          SSE stream disconnected or stale — reconnecting with Last-Event-ID replay (seq {lastSeqRef.current}).
        </div>
      )}
      {status?.control.kind === "unavailable" && (
        <div className="banner error">
          Broker control unavailable ({status.control.error_code} at {status.control.observed_at}). History shown from local store; STOP/RESET/REARM require broker reachability.
        </div>
      )}
      {ctrlSnap?.state === "STOPPING" && (
        <div className="banner warn">
          STOP requested at {ctrlSnap.requested_at ?? "unknown"} — awaiting authoritative broker quiescence ACK (not STOPPED yet).
        </div>
      )}
      {ctrlSnap?.state === "RECOVERY_REQUIRED" && (
        <div className="banner error">
          RECOVERY_REQUIRED — broker fenced uncertain or unfinished effects ({ctrlSnap.reason ?? "inspect audit"}).
        </div>
      )}
      {controlNotice && <div className="banner warn">{controlNotice}</div>}

      <section className="grid">
        <div className="card">
          <h2>Control & Relay</h2>
          <dl className="kv">
            <dt>State</dt>
            <dd>
              {ctrlSnap
                ? ctrlSnap.state
                : status?.control.kind === "unavailable"
                  ? status.control.error_code
                  : "—"}
            </dd>
            <dt>Generation</dt>
            <dd>{ctrlSnap ? String(ctrlSnap.generation) : "—"}</dd>
            <dt>Reconciled / Ready</dt>
            <dd>{ctrlSnap ? `${ctrlSnap.reconciled} / ${ctrlSnap.runner_ready}` : "—"}</dd>
            <dt>STOP Req / ACK</dt>
            <dd>{ctrlSnap ? `${ctrlSnap.requested_at ?? "—"} / ${ctrlSnap.ack_at ?? "pending/none"}` : "—"}</dd>
            <dt>Last Event Seq</dt>
            <dd>{status ? String(status.last_event_sequence) : "—"}</dd>
          </dl>
          <div className="controls-row" style={{ marginTop: 12 }}>
            <button
              type="button"
              className="danger"
              disabled={stopPending || !status?.runner_reachable}
              onClick={() => void onStop()}
            >
              {stopPending ? "Requesting STOP..." : "Emergency STOP (Relay)"}
            </button>
          </div>
          <div className="controls-row" style={{ marginTop: 10 }}>
            <label className="confirm-check">
              <input
                type="checkbox"
                checked={resetConfirmed}
                onChange={(e) => setResetConfirmed(e.target.checked)}
              />
              Confirm RESET
            </label>
            <button
              type="button"
              disabled={!resetConfirmed || resetPending || !ctrlSnap}
              onClick={() => void onReset()}
            >
              {resetPending ? "Resetting..." : "Control RESET"}
            </button>
          </div>
          {detail?.incident.terminal_at && (
            <div className="controls-row" style={{ marginTop: 8 }}>
              <label className="confirm-check">
                <input
                  type="checkbox"
                  checked={rearmConfirmed}
                  onChange={(e) => setRearmConfirmed(e.target.checked)}
                />
                Confirm REARM
              </label>
              <button
                type="button"
                disabled={!rearmConfirmed || rearmPending || ctrlSnap?.state !== "RUNNING"}
                onClick={() => void onRearm()}
              >
                {rearmPending ? "Rearming..." : "Rearm Episode"}
              </button>
            </div>
          )}
        </div>

        <div className="card">
          <h2>Target Observation</h2>
          <dl className="kv">
            <dt>Observed At</dt>
            <dd>{status?.target.observed_at ?? "—"}</dd>
            <dt>Process / Ready / Quote</dt>
            <dd>
              {status?.target.observed_at
                ? `${String(status.target.process_ok)} / ${String(status.target.ready_ok)} / ${String(status.target.functional_ok)}`
                : "No sample"}
            </dd>
            <dt>Active Slot</dt>
            <dd>{status?.target.route?.slot ?? ctrlSnap?.route?.slot ?? "—"}</dd>
            <dt>Slot / Route Epoch</dt>
            <dd>
              {(status?.target.route ?? ctrlSnap?.route)
                ? `${(status?.target.route ?? ctrlSnap?.route)!.slot_epoch} / ${(status?.target.route ?? ctrlSnap?.route)!.route_epoch}`
                : "—"}
            </dd>
            <dt>Revision</dt>
            <dd>{(status?.target.route ?? ctrlSnap?.route)?.revision_id.slice(0, 16) ?? "—"}</dd>
          </dl>
        </div>

        <div className="card">
          <h2>Reference Budget vs Provider Billing</h2>
          <dl className="kv">
            <dt>Reference Cap</dt>
            <dd>{status ? `${status.budget.session_cap_microusd} uUSD` : "—"}</dd>
            <dt>Reserved (In-flight/Unknown)</dt>
            <dd>{status ? `${status.budget.reserved_microusd} uUSD` : "—"}</dd>
            <dt>Settled (Reference)</dt>
            <dd>{status ? `${status.budget.settled_microusd} uUSD` : "—"}</dd>
            <dt>Remaining (Reference)</dt>
            <dd>{status ? `${status.budget.remaining_microusd} uUSD` : "—"}</dd>
            <dt>Actual Provider Spend</dt>
            <dd>
              {status?.mode === "TEST"
                ? "0 (TEST mode: no external calls)"
                : "Expected 0 free-tier; invoice unverified"}
            </dd>
          </dl>
        </div>
      </section>

      <div className="layout-split">
        <aside className="card">
          <h2>Incidents ({incidents.length})</h2>
          {incidents.length === 0 && <p className="muted">No incidents recorded.</p>}
          {incidents.map((inc) => (
            <button
              key={inc.id}
              type="button"
              className={`incident-btn ${selectedId === inc.id ? "active" : ""}`}
              onClick={() => setSelectedId(inc.id)}
            >
              <div>
                <strong>{inc.state}</strong>{" "}
                {inc.outcome ? <span className="muted">({inc.outcome})</span> : null}
              </div>
              <div className="muted">{inc.id}</div>
              <div className="muted">
                {inc.created_at} | attempts {inc.attempt_count}/3
              </div>
            </button>
          ))}
        </aside>

        <main className="card">
          {!detail ? (
            <p className="muted">Select an incident to inspect evidence, decisions, verification receipts, and trace export.</p>
          ) : (
            <div>
              <div className="topbar" style={{ marginBottom: 12 }}>
                <div>
                  <h2>Incident {detail.incident.id}</h2>
                  <div className="muted">
                    State: <strong>{detail.incident.state}</strong> | Outcome:{" "}
                    <strong>{detail.incident.outcome ?? "nonterminal"}</strong> | Mode:{" "}
                    {detail.incident.recovery_mode ?? "none"} | Gen {detail.incident.generation}
                  </div>
                </div>
                <a
                  className="btn-link"
                  href={`/api/v1/incidents/${detail.incident.id}/trace`}
                  download={`${detail.incident.id}.jsonl`}
                >
                  Export JSONL Trace
                </a>
              </div>

              {detail.report && (
                <div className="banner warn">
                  <strong>Report ({detail.report.outcome}):</strong> {detail.report.summary}
                </div>
              )}

              <h3>Verification Receipts ({detail.verifications.length})</h3>
              {detail.verifications.length === 0 ? (
                <p className="muted">No verification receipts.</p>
              ) : (
                <table>
                  <thead>
                    <tr>
                      <th>Subject</th>
                      <th>Passed</th>
                      <th>Slot / Route Epoch</th>
                      <th>Exit / Stability</th>
                      <th>Assertions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {detail.verifications.map((vr) => (
                      <tr key={vr.verification_id}>
                        <td>{vr.subject}</td>
                        <td>{vr.passed ? "PASS" : `FAIL (${vr.error_code ?? "VERIFY_FAILED"})`}</td>
                        <td>
                          {vr.slot_epoch} / {vr.route_epoch ?? "—"}
                        </td>
                        <td>
                          {vr.process_exit_code} / {vr.stability_samples}/3
                        </td>
                        <td>
                          {vr.assertions.filter((a) => a.passed).length}/{vr.assertions.length} passed
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}

              <h3 style={{ marginTop: 16 }}>Decisions & Actions ({detail.decisions.length} / {detail.actions.length})</h3>
              {detail.decisions.map((dec) => (
                <div key={dec.decision_id} className="card" style={{ marginBottom: 8 }}>
                  <div>
                    <strong>{dec.action.name}</strong> ({dec.uncertainty}) — {dec.model_id}
                  </div>
                  <div className="muted">{dec.hypothesis}</div>
                  {dec.usage && (
                    <div className="muted">
                      Usage ({dec.usage.kind}):{" "}
                      {dec.usage.kind === "actual"
                        ? `${dec.usage.input_tokens} in / ${dec.usage.output_tokens} out / ${dec.usage.settled_microusd} uUSD ref`
                        : `${dec.usage.retained_microusd} uUSD retained`}
                    </div>
                  )}
                </div>
              ))}
              {detail.actions.length > 0 && (
                <table>
                  <thead>
                    <tr>
                      <th>Operation</th>
                      <th>Phase</th>
                      <th>Status / Effect</th>
                      <th>Summary</th>
                    </tr>
                  </thead>
                  <tbody>
                    {detail.actions.map((act) => (
                      <tr key={act.action_id}>
                        <td>{act.operation}</td>
                        <td>{act.phase}</td>
                        <td>
                          {act.result ? `${act.result.status} / ${act.result.effect}` : "pending"}
                        </td>
                        <td>{act.result?.result_summary ?? "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}

              <h3 style={{ marginTop: 16 }}>Diagnostic Evidence ({detail.evidence.length})</h3>
              {detail.evidence.map((ev) => (
                <div key={ev.id} style={{ marginBottom: 10 }}>
                  <div className="muted">
                    <span className={`badge ${ev.trust_label === "UNTRUSTED_CONTENT" ? "warn" : "ok"}`}>
                      {ev.trust_label}
                    </span>{" "}
                    {ev.kind} | source={ev.source_id} | redactions={ev.redaction_count} | {ev.observed_at}
                  </div>
                  <pre className="excerpt">{ev.excerpt}</pre>
                </div>
              ))}

              <h3 style={{ marginTop: 16 }}>Audit Timeline ({timeline.length})</h3>
              <table>
                <thead>
                  <tr>
                    <th>Seq</th>
                    <th>Timestamp</th>
                    <th>Type</th>
                    <th>Actor</th>
                    <th>Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {timeline.map((ev) => (
                    <tr key={ev.event_id}>
                      <td>{ev.sequence}</td>
                      <td>{ev.timestamp}</td>
                      <td>{ev.event_type}</td>
                      <td>{ev.actor}</td>
                      <td>
                        {ev.summary}
                        {ev.error_code ? ` [${ev.error_code}]` : ""}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
