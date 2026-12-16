"use client";

import { useState } from "react";
import type { FormEvent } from "react";

import { ApiError, createUser, listUsers, updateUser } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { formatTimestamp } from "@/lib/format";
import { errorMessage, useApiData } from "@/lib/hooks";
import { ROLES, type Role, type User } from "@/lib/types";

import {
  Card,
  DataTable,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  RoleBadge,
  StatusBadge,
} from "../ui";

export function UsersSection() {
  const { user: currentUser } = useAuth();
  const { data, error, loading, refreshing, updatedAt, refresh } = useApiData<
    User[]
  >((signal) => listUsers(signal), []);

  const users = data ?? [];

  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [actionError, setActionError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (creating) return;

    const trimmedEmail = email.trim();
    const trimmedName = fullName.trim();
    if (!trimmedEmail || !trimmedName) {
      setCreateError("Full name and email are required.");
      return;
    }
    if (password.length < 12) {
      setCreateError("Password must be at least 12 characters long.");
      return;
    }

    setCreating(true);
    setCreateError(null);
    setNotice(null);
    try {
      const created = await createUser({
        email: trimmedEmail,
        full_name: trimmedName,
        password,
        role,
      });
      setNotice(`Created user ${created.email} (${created.role}).`);
      setEmail("");
      setFullName("");
      setPassword("");
      setRole("viewer");
      refresh();
    } catch (caught) {
      setCreateError(errorMessage(caught));
    } finally {
      setCreating(false);
    }
  }

  async function patchUser(target: User, patch: Parameters<typeof updateUser>[1]) {
    if (busyId) return;
    setBusyId(target.id);
    setActionError(null);
    setNotice(null);
    try {
      const updated = await updateUser(target.id, patch);
      setNotice(`Updated ${updated.email}.`);
      refresh();
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 403) {
        setActionError("Administrator privileges are required for this change.");
      } else {
        setActionError(errorMessage(caught));
      }
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="section-stack">
      <Card
        title="Operator accounts"
        subtitle={`${users.length} account${users.length === 1 ? "" : "s"} \u00b7 updated ${formatTimestamp(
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
        {actionError ? (
          <div className="banner banner-error" role="alert">
            {actionError}
          </div>
        ) : null}
        {notice ? (
          <div className="banner banner-success" role="status">
            {notice}
          </div>
        ) : null}

        {loading && !data ? (
          <LoadingBlock label="Loading users" />
        ) : users.length === 0 ? (
          <EmptyState title="No users">No operator accounts were returned.</EmptyState>
        ) : (
          <DataTable
            head={
              <tr>
                <th>Name</th>
                <th>Email</th>
                <th>Role</th>
                <th>Active</th>
                <th>Created</th>
                <th>Last login</th>
                <th>Actions</th>
              </tr>
            }
          >
            {users.map((account) => {
              const isSelf = account.id === currentUser?.id;
              const busy = busyId === account.id;
              return (
                <tr key={account.id}>
                  <td>
                    {account.full_name}
                    {isSelf ? <span className="cell-sub">you</span> : null}
                  </td>
                  <td className="cell-mono">{account.email}</td>
                  <td>
                    <RoleBadge role={account.role} />
                  </td>
                  <td>
                    <StatusBadge status={account.is_active ? "online" : "offline"} />
                    <span className="cell-sub">
                      {account.is_active ? "active" : "inactive"}
                    </span>
                  </td>
                  <td className="nowrap">{formatTimestamp(account.created_at)}</td>
                  <td className="nowrap">{formatTimestamp(account.last_login_at)}</td>
                  <td>
                    <div className="row-actions">
                      <select
                        className="input input-small"
                        value={account.role}
                        disabled={busy}
                        aria-label={`Role for ${account.email}`}
                        onChange={(event) => {
                          const nextRole = event.target.value as Role;
                          if (nextRole === account.role) return;
                          void patchUser(account, { role: nextRole });
                        }}
                      >
                        {ROLES.map((option) => (
                          <option key={option} value={option}>
                            {option}
                          </option>
                        ))}
                      </select>
                      <button
                        type="button"
                        className={`button button-small${
                          account.is_active ? " button-danger-ghost" : ""
                        }`}
                        disabled={busy || isSelf}
                        title={
                          isSelf
                            ? "You cannot change your own active state"
                            : undefined
                        }
                        onClick={() =>
                          void patchUser(account, {
                            is_active: !account.is_active,
                          })
                        }
                      >
                        {busy
                          ? "Saving\u2026"
                          : account.is_active
                            ? "Deactivate"
                            : "Activate"}
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </DataTable>
        )}
      </Card>

      <Card title="Create user" subtitle="New operator account">
        <form className="form-grid" onSubmit={handleCreate} noValidate>
          <label className="field">
            <span className="field-label">Full name</span>
            <input
              className="input"
              type="text"
              value={fullName}
              onChange={(event) => setFullName(event.target.value)}
              disabled={creating}
              maxLength={120}
              required
            />
          </label>
          <label className="field">
            <span className="field-label">Email</span>
            <input
              className="input"
              type="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              disabled={creating}
              autoComplete="off"
              required
            />
          </label>
          <label className="field">
            <span className="field-label">
              Password <span className="field-optional">(min. 12 characters)</span>
            </span>
            <input
              className="input"
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              disabled={creating}
              autoComplete="new-password"
              minLength={12}
              required
            />
          </label>
          <label className="field">
            <span className="field-label">Role</span>
            <select
              className="input"
              value={role}
              onChange={(event) => setRole(event.target.value as Role)}
              disabled={creating}
            >
              {ROLES.map((option) => (
                <option key={option} value={option}>
                  {option}
                </option>
              ))}
            </select>
          </label>

          {createError ? (
            <div className="banner banner-error form-span" role="alert">
              {createError}
            </div>
          ) : null}

          <div className="button-row form-span">
            <button
              type="submit"
              className="button button-primary"
              disabled={creating}
            >
              {creating ? "Creating\u2026" : "Create user"}
            </button>
          </div>
        </form>
      </Card>
    </div>
  );
}
