"use client";

import { listAuditLogs } from "@/lib/api";
import { formatTimestamp, summarizePayload } from "@/lib/format";
import { useApiData } from "@/lib/hooks";
import type { AuditLog } from "@/lib/types";

import {
  Card,
  DataTable,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
} from "../ui";

export function AuditLogsSection() {
  const { data, error, loading, refreshing, updatedAt, refresh } = useApiData<
    AuditLog[]
  >((signal) => listAuditLogs(100, signal), []);

  const logs = data ?? [];

  return (
    <Card
      title="Audit logs"
      subtitle={`Most recent administrative activity \u00b7 updated ${formatTimestamp(
        updatedAt ? updatedAt.toISOString() : null,
      )}`}
      actions={
        <button
          type="button"
          className="button button-small"
          onClick={refresh}
          disabled={refreshing}
        >
          {refreshing ? "Refreshing\u2026" : "Refresh"}
        </button>
      }
    >
      {error ? <ErrorBanner message={error} onRetry={refresh} /> : null}
      {loading && !data ? (
        <LoadingBlock label="Loading audit logs" />
      ) : logs.length === 0 ? (
        <EmptyState title="No audit entries">
          No administrative actions have been recorded yet.
        </EmptyState>
      ) : (
        <DataTable
          head={
            <tr>
              <th>Timestamp</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Target</th>
              <th>IP address</th>
              <th>Details</th>
            </tr>
          }
        >
          {logs.map((log) => (
            <tr key={log.id}>
              <td className="cell-mono nowrap">{formatTimestamp(log.created_at)}</td>
              <td>
                <span className="cell-mono">{log.actor_type}</span>
                <span className="cell-sub cell-mono">{log.actor_id}</span>
              </td>
              <td className="cell-mono">{log.action}</td>
              <td>
                {log.target_type ?? "\u2014"}
                {log.target_id ? (
                  <span className="cell-sub cell-mono">{log.target_id}</span>
                ) : null}
              </td>
              <td className="cell-mono">{log.ip_address ?? "\u2014"}</td>
              <td
                className="cell-payload"
                title={log.details ? JSON.stringify(log.details) : undefined}
              >
                {log.details ? summarizePayload(log.details) : "\u2014"}
              </td>
            </tr>
          ))}
        </DataTable>
      )}
    </Card>
  );
}
