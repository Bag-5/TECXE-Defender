"use client";

import { useState } from "react";

import { identityApi } from "@/lib/enterpriseApi";
import type { MfaEnrollStart, MfaStatus, SsoProvider } from "@/lib/enterpriseTypes";
import { useAuth } from "@/lib/auth";
import { errorMessage, useApiData } from "@/lib/hooks";

import { Card, DataTable, EmptyState, ErrorBanner, LoadingBlock, StatusBadge } from "@/components/ui";

export function SecuritySection() {
  const { isAdmin } = useAuth();
  const mfa = useApiData(() => identityApi.mfaStatus(), []);
  const providers = useApiData(() => identityApi.ssoProviders(), []);

  const [enrollment, setEnrollment] = useState<MfaEnrollStart | null>(null);
  const [confirmCode, setConfirmCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [disableCode, setDisableCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [ssoName, setSsoName] = useState("");
  const [issuer, setIssuer] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [ssoError, setSsoError] = useState<string | null>(null);

  async function startEnrollment() {
    setBusy(true);
    setError(null);
    try {
      setEnrollment(await identityApi.mfaStart());
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function confirmEnrollment() {
    setBusy(true);
    setError(null);
    try {
      const result = (await identityApi.mfaConfirm(confirmCode.trim())) as { recovery_codes?: string[] };
      setRecoveryCodes(result.recovery_codes ?? []);
      setEnrollment(null);
      setConfirmCode("");
      mfa.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function disableMfa() {
    setBusy(true);
    setError(null);
    try {
      await identityApi.mfaDisable(disableCode.trim());
      setDisableCode("");
      setRecoveryCodes(null);
      mfa.refresh();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function createProvider() {
    setSsoError(null);
    try {
      await identityApi.createSso({
        name: ssoName.trim(),
        issuer: issuer.trim(),
        client_id: clientId.trim(),
        client_secret: clientSecret,
      });
      setSsoName("");
      setIssuer("");
      setClientId("");
      setClientSecret("");
      providers.refresh();
    } catch (caught) {
      setSsoError(errorMessage(caught));
    }
  }

  const status = mfa.data as MfaStatus | null;

  return (
    <div className="section-stack">
      <Card title="Multi-factor authentication" subtitle="TOTP authenticator app with one-time recovery codes.">
        {mfa.loading ? (
          <LoadingBlock />
        ) : (
          <div className="form-stack">
            <p className="muted-text">
              MFA is {status?.mfa_enabled ? "enabled" : "disabled"} · {status?.recovery_codes_remaining ?? 0} recovery
              code(s) remaining
            </p>

            {error ? <ErrorBanner message={error} /> : null}

            {!status?.mfa_enabled && !enrollment ? (
              <button type="button" className="button button-primary" disabled={busy} onClick={() => void startEnrollment()}>
                Enable MFA
              </button>
            ) : null}

            {enrollment ? (
              <div className="section-stack">
                <p className="muted-text">Add this account to your authenticator app, then confirm with a 6-digit code.</p>
                <pre className="json-preview">{enrollment.provisioning_uri}</pre>
                <p className="cell-mono">Secret: {enrollment.secret}</p>
                <div className="filter-row">
                  <label className="field">
                    <span className="field-label">6-digit code</span>
                    <input
                      className="input"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      value={confirmCode}
                      onChange={(event) => setConfirmCode(event.target.value)}
                    />
                  </label>
                  <button type="button" className="button button-primary" disabled={busy || confirmCode.trim().length < 6} onClick={() => void confirmEnrollment()}>
                    Confirm
                  </button>
                </div>
              </div>
            ) : null}

            {recoveryCodes ? (
              <div className="banner banner-notice">
                <strong>Save these recovery codes now — they are shown once:</strong>
                <pre className="json-preview">{recoveryCodes.join("\n")}</pre>
              </div>
            ) : null}

            {status?.mfa_enabled ? (
              <div className="filter-row">
                <label className="field">
                  <span className="field-label">Code to disable</span>
                  <input
                    className="input"
                    inputMode="numeric"
                    value={disableCode}
                    onChange={(event) => setDisableCode(event.target.value)}
                  />
                </label>
                <button type="button" className="button button-danger-ghost" disabled={busy || !disableCode.trim()} onClick={() => void disableMfa()}>
                  Disable MFA
                </button>
              </div>
            ) : null}
          </div>
        )}
      </Card>

      <Card title="Single sign-on" subtitle="OIDC providers per tenant. Secrets are stored server-side.">
        <div className="form-stack">
          {isAdmin ? (
            <>
              <div className="form-grid">
                <label className="field">
                  <span className="field-label">Name</span>
                  <input className="input" value={ssoName} onChange={(event) => setSsoName(event.target.value)} placeholder="Okta" />
                </label>
                <label className="field">
                  <span className="field-label">Issuer URL</span>
                  <input className="input" value={issuer} onChange={(event) => setIssuer(event.target.value)} placeholder="https://example.okta.com" />
                </label>
                <label className="field">
                  <span className="field-label">Client ID</span>
                  <input className="input" value={clientId} onChange={(event) => setClientId(event.target.value)} />
                </label>
                <label className="field">
                  <span className="field-label">Client secret</span>
                  <input className="input" type="password" value={clientSecret} onChange={(event) => setClientSecret(event.target.value)} />
                </label>
              </div>
              <button
                type="button"
                className="button button-primary"
                disabled={!ssoName.trim() || !issuer.trim() || !clientId.trim()}
                onClick={() => void createProvider()}
              >
                Add provider
              </button>
              {ssoError ? <ErrorBanner message={ssoError} /> : null}
            </>
          ) : (
            <p className="muted-text">Only administrators can manage SSO providers.</p>
          )}

          {providers.loading ? (
            <LoadingBlock />
          ) : (providers.data ?? []).length === 0 ? (
            <EmptyState title="No SSO providers configured" />
          ) : (
            <DataTable
              head={
                <tr>
                  <th>Name</th>
                  <th>Issuer</th>
                  <th>Client ID</th>
                  <th>Enabled</th>
                </tr>
              }
            >
              {(providers.data ?? []).map((provider: SsoProvider) => (
                <tr key={provider.id}>
                  <td>{provider.name}</td>
                  <td className="cell-mono">{provider.issuer}</td>
                  <td className="cell-mono">{provider.client_id}</td>
                  <td>
                    <StatusBadge status={provider.enabled ? "enabled" : "disabled"} />
                  </td>
                </tr>
              ))}
            </DataTable>
          )}
        </div>
      </Card>
    </div>
  );
}
