"use client";

import { useState } from "react";

import { aiApi, huntingApi } from "@/lib/enterpriseApi";
import type { HuntResult, NlQueryResult } from "@/lib/enterpriseTypes";
import { errorMessage, useApiData } from "@/lib/hooks";

import {
  Card,
  DataTable,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  PageHeader,
  StatusBadge,
} from "@/components/ui";

function cellText(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value);
}

export default function HuntingPage() {
  const [query, setQuery] = useState('category = process since:24h');
  const [result, setResult] = useState<HuntResult | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  const [saveName, setSaveName] = useState("");
  const [saveMessage, setSaveMessage] = useState<string | null>(null);

  const [question, setQuestion] = useState("Show me latest PowerShell process executions");
  const [nl, setNl] = useState<NlQueryResult | null>(null);
  const [nlError, setNlError] = useState<string | null>(null);
  const [nlBusy, setNlBusy] = useState(false);

  const describe = useApiData((signal) => huntingApi.describe(), []);
  const saved = useApiData((signal) => huntingApi.saved(), []);

  async function runQuery(text: string, limit?: number) {
    setRunning(true);
    setRunError(null);
    try {
      const data = await huntingApi.run(text, limit);
      setResult(data);
    } catch (caught) {
      setRunError(errorMessage(caught));
    } finally {
      setRunning(false);
    }
  }

  async function saveQuery() {
    if (!saveName.trim() || !query.trim()) return;
    setSaveMessage(null);
    try {
      await huntingApi.createSaved({ name: saveName.trim(), query_text: query });
      setSaveName("");
      setSaveMessage("Saved query created.");
      saved.refresh();
    } catch (caught) {
      setSaveMessage(errorMessage(caught));
    }
  }

  async function askAi() {
    if (!question.trim()) return;
    setNlBusy(true);
    setNlError(null);
    setNl(null);
    try {
      setNl(await aiApi.nlQuery(question.trim()));
    } catch (caught) {
      setNlError(errorMessage(caught));
    } finally {
      setNlBusy(false);
    }
  }

  const columns = result?.columns ?? [];

  return (
    <div className="page-stack">
      <PageHeader
        title="Threat hunting"
        description="Search the activity reports from all monitored computers. The built-in search language is safe to use, and the AI helper only suggests a search — it never runs anything without you pressing the button."
      />

      <Card title="Query" subtitle={describe.data?.example ? `Example: ${describe.data.example}` : "Filters, time ranges, stats, sort, limit"}>
        <div className="form-stack">
          <label className="field">
            <span className="field-label">Query</span>
            <textarea
              className="input"
              rows={3}
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              spellCheck={false}
            />
          </label>
          <div className="button-row">
            <button
              type="button"
              className="button button-primary"
              disabled={running || !query.trim()}
              onClick={() => void runQuery(query)}
            >
              {running ? "Running..." : "Run query"}
            </button>
            <input
              className="input input-small"
              placeholder="Save as..."
              value={saveName}
              onChange={(event) => setSaveName(event.target.value)}
            />
            <button type="button" className="button" onClick={() => void saveQuery()}>
              Save query
            </button>
          </div>
          {runError ? <ErrorBanner message={runError} /> : null}
          {saveMessage ? <div className="banner banner-notice">{saveMessage}</div> : null}
          {describe.data ? (
            <p className="muted-text">
              Fields: {describe.data.fields.slice(0, 12).join(", ")} ... | Aggregates:{" "}
              {describe.data.aggregates.join(", ")}
            </p>
          ) : null}
        </div>
      </Card>

      <Card title="Natural language hunting" subtitle="AI proposes a query for review. Execution requires your explicit confirmation.">
        <div className="form-stack">
          <label className="field">
            <span className="field-label">Ask a question</span>
            <input
              className="input"
              value={question}
              onChange={(event) => setQuestion(event.target.value)}
              placeholder="Which hosts connected to a rare domain this week?"
            />
          </label>
          <div className="button-row">
            <button type="button" className="button" disabled={nlBusy} onClick={() => void askAi()}>
              {nlBusy ? "Translating..." : "Translate to query"}
            </button>
          </div>
          {nlError ? <ErrorBanner message={nlError} /> : null}
          {nl ? (
            <div className="banner banner-notice">
              <div>
                <strong>Proposed query ({nl.model ?? "AI"}):</strong>
                <pre className="json-preview">{nl.query}</pre>
                <p>{nl.explanation}</p>
              </div>
              <button
                type="button"
                className="button button-primary button-small"
                onClick={() => {
                  setQuery(nl.query);
                  void runQuery(nl.query);
                }}
              >
                Confirm and run
              </button>
            </div>
          ) : null}
        </div>
      </Card>

      {result ? (
        <Card
          title="Results"
          subtitle={`${result.row_count} row(s) in ${result.took_ms} ms${result.aggregated ? " (aggregated)" : ""}`}
        >
          {columns.length === 0 || result.rows.length === 0 ? (
            <EmptyState title="No matching events" />
          ) : (
            <DataTable
              head={
                <tr>
                  {columns.map((column) => (
                    <th key={column}>{column}</th>
                  ))}
                </tr>
              }
            >
              {result.rows.map((row, index) => (
                <tr key={index}>
                  {columns.map((column) => (
                    <td key={column} className="cell-mono">
                      {cellText(row[column])}
                    </td>
                  ))}
                </tr>
              ))}
            </DataTable>
          )}
        </Card>
      ) : null}

      <Card title="Saved queries">
        {saved.loading ? (
          <LoadingBlock />
        ) : saved.error ? (
          <ErrorBanner message={saved.error} onRetry={saved.refresh} />
        ) : (saved.data ?? []).length === 0 ? (
          <EmptyState title="No saved queries yet" />
        ) : (
          <DataTable
            head={
              <tr>
                <th>Name</th>
                <th>Query</th>
                <th>Shared</th>
                <th />
              </tr>
            }
          >
            {(saved.data ?? []).map((item) => (
              <tr key={item.id}>
                <td>{item.name}</td>
                <td className="cell-mono">{item.query_text}</td>
                <td>
                  <StatusBadge status={item.is_shared ? "shared" : "private"} />
                </td>
                <td className="row-actions">
                  <button
                    type="button"
                    className="button button-small"
                    onClick={() => {
                      setQuery(item.query_text);
                      void runQuery(item.query_text);
                    }}
                  >
                    Run
                  </button>
                  <button
                    type="button"
                    className="button button-small button-danger-ghost"
                    onClick={() => void huntingApi.deleteSaved(item.id).then(saved.refresh)}
                  >
                    Delete
                  </button>
                </td>
              </tr>
            ))}
          </DataTable>
        )}
      </Card>
    </div>
  );
}
