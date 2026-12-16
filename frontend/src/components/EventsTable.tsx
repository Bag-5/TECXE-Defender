"use client";

import Link from "next/link";

import { formatTimestamp, summarizePayload } from "@/lib/format";
import type { EventRecord } from "@/lib/types";

import { DataTable, EmptyState } from "./ui";

const CATEGORY_TONES: Record<string, string> = {
  process: "cat-process",
  file: "cat-file",
  network: "cat-network",
  account: "cat-account",
  system: "cat-system",
  agent: "cat-agent",
  detection: "cat-detection",
};

export function CategoryBadge({ category }: { category: string }) {
  const tone = CATEGORY_TONES[category] ?? "cat-other";
  return <span className={`badge category-badge ${tone}`}>{category}</span>;
}

export function EventsTable({
  events,
  showEndpoint = true,
  emptyMessage = "No events have been recorded for this filter.",
}: {
  events: EventRecord[];
  showEndpoint?: boolean;
  emptyMessage?: string;
}) {
  if (events.length === 0) {
    return <EmptyState title="No events">{emptyMessage}</EmptyState>;
  }

  return (
    <DataTable
      head={
        <tr>
          <th>Occurred</th>
          <th>Category</th>
          <th>Event type</th>
          <th>Source</th>
          {showEndpoint ? <th>Endpoint</th> : null}
          <th>Payload</th>
        </tr>
      }
    >
      {events.map((event) => (
        <tr key={event.id}>
          <td className="cell-mono nowrap">{formatTimestamp(event.occurred_at)}</td>
          <td>
            <CategoryBadge category={event.category} />
          </td>
          <td className="cell-mono">{event.event_type}</td>
          <td className="cell-muted">{event.source}</td>
          {showEndpoint ? (
            <td className="cell-mono">
              <Link className="table-link" href={`/endpoints/${event.endpoint_id}`}>
                {event.endpoint_id.slice(0, 8)}
              </Link>
            </td>
          ) : null}
          <td className="cell-payload" title={JSON.stringify(event.payload)}>
            {summarizePayload(event.payload)}
          </td>
        </tr>
      ))}
    </DataTable>
  );
}
