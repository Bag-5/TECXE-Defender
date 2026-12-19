"use client";

import { useState } from "react";

import { getReadiness } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { formatTimestamp } from "@/lib/format";
import { useApiData } from "@/lib/hooks";
import type { ReadinessResponse } from "@/lib/types";

import { AppearanceSection } from "@/components/settings/AppearanceSection";
import { AuditLogsSection } from "@/components/settings/AuditLogsSection";
import { EnrollmentTokensSection } from "@/components/settings/EnrollmentTokensSection";
import { SecuritySection } from "@/components/settings/SecuritySection";
import { UsersSection } from "@/components/settings/UsersSection";
import {
  Card,
  ErrorBanner,
  LoadingBlock,
  Notice,
  PageHeader,
  RoleBadge,
  StatusBadge,
} from "@/components/ui";

type TabId = "profile" | "appearance" | "security" | "users" | "tokens" | "audit" | "system";

interface TabDefinition {
  id: TabId;
  label: string;
  adminOnly: boolean;
}

const TABS: TabDefinition[] = [
  { id: "profile", label: "Profile", adminOnly: false },
  { id: "appearance", label: "Appearance", adminOnly: false },
  { id: "security", label: "Security", adminOnly: false },
  { id: "users", label: "Users", adminOnly: true },
  { id: "tokens", label: "Enrollment tokens", adminOnly: true },
  { id: "audit", label: "Audit logs", adminOnly: true },
  { id: "system", label: "System", adminOnly: false },
];

function formatCheckValue(value: unknown): string {
  if (value === null || value === undefined) return "\u2014";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    if (typeof record.status === "string") return record.status;
    if (typeof record.ok === "boolean") return record.ok ? "ok" : "failed";
    try {
      return JSON.stringify(value);
    } catch {
      return "unserializable";
    }
  }
  return String(value);
}

function ProfileSection() {
  const { user } = useAuth();
  if (!user) return null;

  return (
    <Card title="Profile" subtitle="Information about the signed-in operator">
      <dl className="meta-grid">
        <div className="meta-item">
          <dt>Full name</dt>
          <dd>{user.full_name}</dd>
        </div>
        <div className="meta-item">
          <dt>Email</dt>
          <dd className="cell-mono">{user.email}</dd>
        </div>
        <div className="meta-item">
          <dt>Role</dt>
          <dd>
            <RoleBadge role={user.role} />
          </dd>
        </div>
        <div className="meta-item">
          <dt>Account status</dt>
          <dd>
            <StatusBadge status={user.is_active ? "online" : "offline"} />
            <span className="cell-sub">
              {user.is_active ? "active" : "inactive"}
            </span>
          </dd>
        </div>
        <div className="meta-item">
          <dt>User ID</dt>
          <dd className="cell-mono">{user.id}</dd>
        </div>
        <div className="meta-item">
          <dt>Created</dt>
          <dd>{formatTimestamp(user.created_at)}</dd>
        </div>
        <div className="meta-item">
          <dt>Last login</dt>
          <dd>{formatTimestamp(user.last_login_at)}</dd>
        </div>
      </dl>
    </Card>
  );
}

function SystemSection() {
  const { data, error, loading, refreshing, updatedAt, refresh } =
    useApiData<ReadinessResponse>((signal) => getReadiness(signal), []);

  const checks = data ? Object.entries(data.checks ?? {}) : [];

  return (
    <Card
      title="System health"
      subtitle={`Backend readiness probe \u00b7 checked ${formatTimestamp(
        updatedAt ? updatedAt.toISOString() : null,
      )}`}
      actions={
        <button
          type="button"
          className="button button-small"
          onClick={refresh}
          disabled={refreshing}
        >
          {refreshing ? "Checking\u2026" : "Check again"}
        </button>
      }
    >
      {error ? <ErrorBanner message={error} onRetry={refresh} /> : null}
      {loading && !data ? (
        <LoadingBlock label="Checking backend readiness" />
      ) : null}
      {data ? (
        <div className="system-panel">
          <dl className="meta-grid">
            <div className="meta-item">
              <dt>Overall status</dt>
              <dd>
                <StatusBadge status={data.status} />
              </dd>
            </div>
            <div className="meta-item">
              <dt>Service</dt>
              <dd className="cell-mono">{data.service}</dd>
            </div>
            <div className="meta-item">
              <dt>Version</dt>
              <dd className="cell-mono">{data.version}</dd>
            </div>
          </dl>

          <div>
            <h3 className="subheading">Dependency checks</h3>
            {checks.length === 0 ? (
              <p className="muted-text">No individual checks were reported.</p>
            ) : (
              <ul className="collector-list">
                {checks.map(([name, value]) => {
                  const rendered = formatCheckValue(value);
                  const passed = ["ok", "ready", "healthy", "up", "passed", "true"].includes(
                    rendered.toLowerCase(),
                  );
                  return (
                    <li
                      key={name}
                      className={`collector-item ${
                        passed ? "collector-ok" : "collector-fail"
                      }`}
                    >
                      <span className="collector-name">{name}</span>
                      <span className="collector-state">{rendered}</span>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </div>
      ) : null}
    </Card>
  );
}

export default function SettingsPage() {
  const { user, isAdmin } = useAuth();
  const [tab, setTab] = useState<TabId>("profile");

  const visibleTabs = TABS.filter((item) => !item.adminOnly || isAdmin);
  const activeTab =
    visibleTabs.find((item) => item.id === tab)?.id ?? "profile";

  return (
    <>
      <PageHeader
        title="Settings"
        description="Operator profile, access administration and platform readiness."
      />

      {!isAdmin ? (
        <Notice>
          Administrator sections (Users, Enrollment tokens, Audit logs) are
          hidden for the {user?.role ?? "current"} role.
        </Notice>
      ) : null}

      <div className="tabs" role="tablist" aria-label="Settings sections">
        {visibleTabs.map((item) => (
          <button
            key={item.id}
            type="button"
            role="tab"
            id={`settings-tab-${item.id}`}
            aria-selected={activeTab === item.id}
            aria-controls={`settings-panel-${item.id}`}
            className={`tab${activeTab === item.id ? " active" : ""}`}
            onClick={() => setTab(item.id)}
          >
            {item.label}
          </button>
        ))}
      </div>

      <div
        id={`settings-panel-${activeTab}`}
        role="tabpanel"
        aria-labelledby={`settings-tab-${activeTab}`}
        className="tab-panel"
      >
        {activeTab === "profile" ? <ProfileSection /> : null}
        {activeTab === "appearance" ? <AppearanceSection /> : null}
        {activeTab === "security" ? <SecuritySection /> : null}
        {activeTab === "users" && isAdmin ? <UsersSection /> : null}
        {activeTab === "tokens" && isAdmin ? <EnrollmentTokensSection /> : null}
        {activeTab === "audit" && isAdmin ? <AuditLogsSection /> : null}
        {activeTab === "system" ? <SystemSection /> : null}
      </div>
    </>
  );
}
