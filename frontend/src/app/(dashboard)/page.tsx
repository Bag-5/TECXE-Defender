"use client";

import { getOverview } from "@/lib/api";
import { formatCount } from "@/lib/format";
import { useApiData } from "@/lib/hooks";
import type { Overview } from "@/lib/types";

import { EventsTable } from "@/components/EventsTable";
import {
  Card,
  ErrorBanner,
  LastUpdated,
  LoadingBlock,
  PageHeader,
  StatCard,
} from "@/components/ui";

export default function OverviewPage() {
  const { data, error, loading, refreshing, updatedAt, refresh } =
    useApiData<Overview>((signal) => getOverview(signal), [], {
      intervalMs: 10_000,
    });

  const categories = data
    ? Object.entries(data.events_by_category_last_24h ?? {}).sort(
        (a, b) => b[1] - a[1],
      )
    : [];
  const categoryMax = categories.reduce(
    (max, [, value]) => Math.max(max, value),
    1,
  );

  return (
    <>
      <PageHeader
        title="Overview"
        description="Fleet status and event activity across registered endpoints."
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

      {loading && !data ? (
        <LoadingBlock label="Loading platform overview" />
      ) : null}

      {data ? (
        <>
          <div className="stat-grid">
            <StatCard
              label="Endpoints"
              value={formatCount(data.endpoints_total)}
              hint="Registered devices"
            />
            <StatCard
              label="Online"
              value={formatCount(data.endpoints_online)}
              hint="Reporting within the heartbeat window"
              tone="positive"
            />
            <StatCard
              label="Offline"
              value={formatCount(data.endpoints_offline)}
              hint="Missed heartbeat"
              tone="warning"
            />
            <StatCard
              label="Revoked"
              value={formatCount(data.endpoints_revoked)}
              hint="Access withdrawn"
              tone="critical"
            />
            <StatCard
              label="Events total"
              value={formatCount(data.events_total)}
              hint="All recorded telemetry"
            />
            <StatCard
              label="Events 24h"
              value={formatCount(data.events_last_24h)}
              hint="Last rolling 24 hours"
              tone="muted"
            />
          </div>

          <div className="overview-columns">
            <Card
              title="Events by category"
              subtitle="Last 24 hours"
              className="overview-categories"
            >
              {categories.length === 0 ? (
                <p className="muted-text">
                  No events have been recorded in the last 24 hours.
                </p>
              ) : (
                <ul className="category-list">
                  {categories.map(([category, count]) => (
                    <li key={category} className="category-row">
                      <span className="category-name">{category}</span>
                      <span className="category-bar-track">
                        <span
                          className="category-bar"
                          style={{
                            width: `${Math.max(
                              3,
                              Math.round((count / categoryMax) * 100),
                            )}%`,
                          }}
                        />
                      </span>
                      <span className="category-count">{formatCount(count)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Card>

            <Card
              title="Recent events"
              subtitle="Most recent telemetry received by the platform"
            >
              <EventsTable
                events={data.recent_events ?? []}
                emptyMessage="No events have been received yet. Enrol an endpoint to begin collecting telemetry."
              />
            </Card>
          </div>
        </>
      ) : null}

      {!loading && !data && !error ? (
        <p className="muted-text">No overview data is available.</p>
      ) : null}
    </>
  );
}
