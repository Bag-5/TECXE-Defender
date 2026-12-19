"use client";

import { useState } from "react";

import { listEvents } from "@/lib/api";
import { formatCount } from "@/lib/format";
import { useApiData } from "@/lib/hooks";
import { EVENT_CATEGORIES, type EventRecord } from "@/lib/types";

import { EventsTable } from "@/components/EventsTable";
import {
  Card,
  ErrorBanner,
  LastUpdated,
  LoadingBlock,
  PageHeader,
} from "@/components/ui";

export default function EventsPage() {
  const [category, setCategory] = useState("");

  const { data, error, loading, refreshing, updatedAt, refresh } = useApiData<
    EventRecord[]
  >(
    (signal) =>
      listEvents({ limit: 100, category: category || undefined }, signal),
    [category],
    { intervalMs: 10_000 },
  );

  const events = data ?? [];

  return (
    <>
      <PageHeader
        title="Events"
        description="Activity reports sent in by the monitored computers (programs starting, sign-ins, file changes)."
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
        title="Event stream"
        subtitle={`${formatCount(events.length)} most recent events`}
        actions={
          <div className="toolbar">
            <select
              className="input input-select"
              value={category}
              onChange={(event) => setCategory(event.target.value)}
              aria-label="Filter events by category"
            >
              <option value="">All categories</option>
              {EVENT_CATEGORIES.map((option) => (
                <option key={option} value={option}>
                  {option}
                </option>
              ))}
            </select>
          </div>
        }
      >
        {loading && !data ? (
          <LoadingBlock label="Loading events" />
        ) : (
          <EventsTable
            events={events}
            emptyMessage={
              category
                ? `No ${category} events have been recorded yet.`
                : "No events have been received yet. Enrol an endpoint to begin collecting telemetry."
            }
          />
        )}
      </Card>
    </>
  );
}
