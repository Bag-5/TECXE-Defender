"use client";

import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { useRouter } from "next/navigation";

import { ApiError } from "@/lib/api";
import { useAuth } from "@/lib/auth";

export default function LoginPage() {
  const { user, loading, login } = useAuth();
  const router = useRouter();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [mfaRequired, setMfaRequired] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!loading && user) {
      router.replace("/");
    }
  }, [loading, user, router]);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !password) {
      setError("Enter your email address and password.");
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      await login(trimmedEmail, password, mfaCode.trim() || undefined);
    } catch (caught) {
      if (caught instanceof ApiError) {
        const reason =
          caught.details && typeof caught.details === "object"
            ? (caught.details as { reason?: string }).reason
            : undefined;
        if (caught.status === 429) {
          setError(
            "Too many sign-in attempts. Wait a moment before trying again.",
          );
        } else if (reason === "mfa_required") {
          setMfaRequired(true);
          setError("Enter the 6-digit code from your authenticator app.");
        } else if (reason === "invalid_mfa_code") {
          setMfaRequired(true);
          setError("Invalid MFA code. Try again.");
        } else if (caught.status === 401) {
          setError("Invalid email or password.");
        } else {
          setError(caught.message);
        }
      } else {
        setError("Sign-in failed. Check that the backend API is reachable.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="login-screen">
      <div className="login-panel">
        <div className="login-brand">
          <span className="brand-mark" aria-hidden="true" />
          <div>
            <p className="login-brand-name">TECXE-Defender</p>
            <p className="login-brand-sub">Security operations console</p>
          </div>
        </div>

        <h1 className="login-title">Sign in</h1>
        <p className="login-description">
          Authenticate with your operator account to access the dashboard.
        </p>

        <form className="form-stack" onSubmit={handleSubmit} noValidate>
          <label className="field">
            <span className="field-label">Email</span>
            <input
              className="input"
              type="email"
              name="email"
              autoComplete="username"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              placeholder="analyst@example.com"
              disabled={submitting}
              required
            />
          </label>

          <label className="field">
            <span className="field-label">Password</span>
            <input
              className="input"
              type="password"
              name="password"
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              disabled={submitting}
              required
            />
          </label>

          {mfaRequired ? (
            <label className="field">
              <span className="field-label">MFA code</span>
              <input
                className="input"
                type="text"
                name="mfa_code"
                inputMode="numeric"
                autoComplete="one-time-code"
                value={mfaCode}
                onChange={(event) => setMfaCode(event.target.value)}
                placeholder="123456"
                disabled={submitting}
                required
              />
            </label>
          ) : null}

          {error ? (
            <div className="banner banner-error" role="alert">
              {error}
            </div>
          ) : null}

          <button
            type="submit"
            className="button button-primary button-block"
            disabled={submitting || loading}
          >
            {submitting ? "Signing in\u2026" : "Sign in"}
          </button>
        </form>

        <p className="login-footnote">
          Access is role-based. Administrative sections require an administrator
          account.
        </p>
      </div>
    </div>
  );
}
