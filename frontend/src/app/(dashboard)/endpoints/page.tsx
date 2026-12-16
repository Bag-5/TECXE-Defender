"use client";

import Link from "next/link";
import { useMemo, useState } from "react";

import { listEndpoints } from "@/lib/api";
import { formatCount, formatTimestamp } from "@/lib/format";
import { useApiData } from "@/lib/hooks";
import type { Endpoint } from "@/lib/types";

import {
  Card,
  DataTable,
  EmptyState,
  ErrorBanner,
  LastUpdated,
  LoadingBlock,
  PageHeader,
  StatusBadge,
} from "@/components/ui";

function matches(endpoint: Endpoint, query: string): boolean {
  if (!query) return true;
  const haystack = [
    endpoint.hostname,
    endpoint.device_id,
    endpoint.os_name,
    endpoint.os_version,
    endpoint.agent_version,
    endpoint.ip_address,
    endpoint.status,
  ]
    .join(" ")
    .toLowerCase();
  return haystack.includes(query);
}

export default function EndpointsPage() {
  const { data, error, loading, refreshing, updatedAt, refresh } = useApiData<
    Endpoint[]
  >((signal) => listEndpoints(signal), [], { intervalMs: 15_000 });

  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("all");

  const endpoints = data ?? [];

  const filtered = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return endpoints.filter(
      (endpoint) =>
        matches(endpoint, normalized) &&
        (status === "all" || endpoint.status === status),
    );
  }, [endpoints, query, status]);

  return (
    <>
      <PageHeader
        title="Endpoints"
        description="Registered agent installations and their current security status."
        actions={
          <>
            <LastUpdated at={updatedAt} />
            <button
              type="button"
              className="button"
              onClick={refresh}
              disabled={refreshing}
            >
              {refreshing ? "Refreshing\u2026" : "Refresh"}
            </button>
          </>
        }
      />

      {error ? <ErrorBanner message={error} onRetry={refresh} /> : null}

      <Card
        title="Fleet"
        subtitle={`${formatCount(filtered.length)} of ${formatCount(
          endpoints.length,
        )} endpoints`}
        actions={
          <div className="toolbar">
            <input
              className="input input-search"
              type="search"
              placeholder="Search hostname, IP, OS, agent version"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              aria-label="Search endpoints"
            />
            <select
              className="input input-select"
              value={status}
              onChange={(event) => setStatus(event.target.value)}
              aria-label="Filter by status"
            >
              <option value="all">All statuses</option>
              <option value="online">Online</option>
              <option value="offline">Offline</option>
              <option value="revoked">Revoked</option>
            </select>
          </div>
        }
      >
        {loading && !data ? (
          <LoadingBlock label="Loading endpoints" />
        ) : filtered.length === 0 ? (
          <EmptyState title="No endpoints match">
            {endpoints.length === 0
              ? "No endpoints are registered yet. Create an enrollment token in Settings to enrol the first agent."
              : "Adjust the search text or status filter to see more results."}
          </EmptyState>
        ) : (
          <DataTable
            head={
              <tr>
                <th>Hostname</th>
                <th>Operating system</th>
                <th>Agent</th>
                <th>IP address</th>
                <th>Status</th>
                <th>Last seen</th>
                <th>Registered</th>
                <th aria-label="Actions" />
              </tr>
            }
          >
            {filtered.map((endpoint) => (
              <tr key={endpoint.id}>
                <td>
                  <Link className="table-link" href={`/endpoints/${endpoint.id}`}>
                    {endpoint.hostname}
                  </Link>
                  <div className="cell-sub">{endpoint.device_id}</div>
                </td>
                <td>
                  {endpoint.os_name} {endpoint.os_version}
                  <div className="cell-sub">{endpoint.architecture}</div>
                </td>
                <td className="cell-mono">{endpoint.agent_version}</td>
                <td className="cell-mono">{endpoint.ip_address}</td>
                <td>
                  <StatusBadge status={endpoint.status} />
                </td>
                <td className="nowrap">{formatTimestamp(endpoint.last_seen_at)}</td>
                <td className="nowrap">{formatTimestamp(endpoint.registered_at)}</td>
                <td>
                  <Link className="button button-small" href={`/endpoints/${endpoint.id}`}>
                    Detail
                  </Link>
                </td>
              </tr>
            ))}
          </DataTable>
        )}
      </Card>
    </>
  );
}
