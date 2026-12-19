"use client";

import { useState } from "react";

import { listAlerts, listIncidents } from "@/lib/api";
import { aiApi } from "@/lib/enterpriseApi";
import type { AiReport, EvalResult, GuardrailsResult, NlQueryResult, TriageResult } from "@/lib/enterpriseTypes";
import { errorMessage, useApiData } from "@/lib/hooks";
import { formatTimestamp } from "@/lib/format";

import {
  Card,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  PageHeader,
  StatusBadge,
} from "@/components/ui";

function CheckList({ checks }: { checks: Record<string, boolean> }) {
  return (
    <ul className="section-stack" style={{ listStyle: "none", padding: 0 }}>
      {Object.entries(checks).map(([name, ok]) => (
        <li key={name} className="list-card-main">
          <StatusBadge status={ok ? "ok" : "failed"} />
          <span className="cell-mono">{name}</span>
        </li>
      ))}
    </ul>
  );
}

export default function AiOpsPage() {
  const alerts = useApiData((signal) => listAlerts({ limit: 200 }, signal), []);
  const incidents = useApiData((signal) => listIncidents({ limit: 200 }, signal), []);

  const [alertId, setAlertId] = useState("");
  const [triage, setTriage] = useState<TriageResult | null>(null);
  const [triageBusy, setTriageBusy] = useState(false);

  const [question, setQuestion] = useState("");
  const [nl, setNl] = useState<NlQueryResult | null>(null);

  const [incidentId, setIncidentId] = useState("");
  const [useAi, setUseAi] = useState(true);
  const [report, setReport] = useState<AiReport | null>(null);

  const [guardrails, setGuardrails] = useState<GuardrailsResult | null>(null);
  const [evalResult, setEvalResult] = useState<EvalResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function runTriage() {
    if (!alertId) return;
    setTriageBusy(true);
    setError(null);
    try {
      setTriage(await aiApi.triage(alertId));
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setTriageBusy(false);
    }
  }

  async function runNl() {
    if (!question.trim()) return;
    setBusy(true);
    setError(null);
    setNl(null);
    try {
      setNl(await aiApi.nlQuery(question.trim()));
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function draftReport() {
    if (!incidentId) return;
    setBusy(true);
    setError(null);
    try {
      setReport(await aiApi.report(incidentId, useAi));
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function checkGuardrails() {
    setBusy(true);
    try {
      setGuardrails(await aiApi.guardrails());
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function runEval() {
    setBusy(true);
    try {
      setEvalResult(await aiApi.runEval());
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  const triageResult = triage?.result as Record<string, unknown> | null | undefined;

  return (
    <div className="page-stack">
      <PageHeader
        title="AI operations"
        description="The AI helper explains alerts and suggests next steps. Its advice is labelled AI-ADVISORY, is based only on the evidence shown, and it can never act on its own. Warnings themselves come from fixed rules, with or without AI."
      />

      {error ? <ErrorBanner message={error} /> : null}

      <Card title="Alert triage" subtitle="Produces an advisory assessment from the alert's evidence bundle.">
        <div className="form-stack">
          <div className="filter-row">
            <label className="field" style={{ flex: 1 }}>
              <span className="field-label">Alert</span>
              <select className="input input-select" value={alertId} onChange={(event) => setAlertId(event.target.value)}>
                <option value="">Select…</option>
                {(alerts.data ?? []).map((alert) => (
                  <option key={alert.id} value={alert.id}>
                    {alert.title}
                  </option>
                ))}
              </select>
            </label>
            <button type="button" className="button button-primary" disabled={!alertId || triageBusy} onClick={() => void runTriage()}>
              {triageBusy ? "Triaging…" : "Triage"}
            </button>
          </div>
          {triageResult ? (
            <div className="ai-advisory">
              <p>
                <strong>AI-ADVISORY</strong> · likelihood {String(triageResult.likelihood ?? "?")} · score{" "}
                {String(triageResult.score ?? "?")}
              </p>
              <p>{String(triageResult.summary ?? "")}</p>
              <p className="muted-text">{String(triageResult.reasoning ?? "")}</p>
              {Array.isArray(triageResult.next_steps) && triageResult.next_steps.length > 0 ? (
                <ul>
                  {(triageResult.next_steps as string[]).map((step, index) => (
                    <li key={index}>{step}</li>
                  ))}
                </ul>
              ) : null}
              <small>Model {String(triageResult.model ?? "?")} · prompt {String(triageResult.prompt_version ?? "?")} · no autonomous action</small>
            </div>
          ) : triage ? (
            <EmptyState title="No advisory result returned" />
          ) : null}
        </div>
      </Card>

      <Card title="Natural language → hunting query" subtitle="Drafts a query for review; nothing runs automatically.">
        <div className="form-stack">
          <div className="filter-row">
            <label className="field" style={{ flex: 1 }}>
              <span className="field-label">Question</span>
              <input className="input" value={question} onChange={(event) => setQuestion(event.target.value)} placeholder="Which processes spawned PowerShell in the last day?" />
            </label>
            <button type="button" className="button button-primary" disabled={busy || !question.trim()} onClick={() => void runNl()}>
              Draft query
            </button>
          </div>
          {nl ? (
            <div className="banner banner-notice">
              <pre className="json-preview">{nl.query}</pre>
              <p>{nl.explanation}</p>
              <p className="muted-text">
                Valid: {nl.valid ? "yes" : "no"} · executed: {nl.executed ? "yes" : "no"} · requires confirmation:{" "}
                {nl.requires_confirmation ? "yes" : "no"}
              </p>
            </div>
          ) : null}
        </div>
      </Card>

      <Card title="Incident report drafting" subtitle="Evidence-grounded narrative, deterministic fallback when AI is off.">
        <div className="form-stack">
          <div className="filter-row">
            <label className="field" style={{ flex: 1 }}>
              <span className="field-label">Incident</span>
              <select className="input input-select" value={incidentId} onChange={(event) => setIncidentId(event.target.value)}>
                <option value="">Select…</option>
                {(incidents.data ?? []).map((incident) => (
                  <option key={incident.id} value={incident.id}>
                    {incident.title}
                  </option>
                ))}
              </select>
            </label>
            <label className="field field-checkbox">
              <input type="checkbox" checked={useAi} onChange={(event) => setUseAi(event.target.checked)} />
              <span>Use AI narrative</span>
            </label>
            <button type="button" className="button button-primary" disabled={!incidentId || busy} onClick={() => void draftReport()}>
              Draft report
            </button>
          </div>
          {report ? (
            <div className="section-stack">
              <h3 className="section-heading">
                {String((report as Record<string, unknown>).title ?? "Report")}
              </h3>
              <pre className="json-preview">{String((report as Record<string, unknown>).markdown ?? JSON.stringify(report, null, 2))}</pre>
              <button type="button" className="button button-small" onClick={() => void aiApi.reportPdf(report.id)}>
                Download PDF
              </button>
            </div>
          ) : null}
        </div>
      </Card>

      <Card
        title="Guardrails & eval"
        subtitle="Self-test of redaction, injection neutralisation, and evidence grounding."
        actions={
          <div className="button-row">
            <button type="button" className="button button-small" disabled={busy} onClick={() => void checkGuardrails()}>
              Run guardrails
            </button>
            <button type="button" className="button button-small" disabled={busy} onClick={() => void runEval()}>
              Run eval
            </button>
          </div>
        }
      >
        {busy && !guardrails && !evalResult ? (
          <LoadingBlock />
        ) : (
          <div className="section-stack">
            {guardrails ? <CheckList checks={guardrails.checks} /> : <p className="muted-text">Guardrails not run yet.</p>}
            {evalResult ? (
              <div>
                <h3 className="section-heading">AI eval</h3>
                <pre className="json-preview">{JSON.stringify(evalResult.ai_eval, null, 2)}</pre>
              </div>
            ) : null}
          </div>
        )}
      </Card>

      <p className="muted-text">Generated {formatTimestamp(new Date().toISOString())}</p>
    </div>
  );
}
