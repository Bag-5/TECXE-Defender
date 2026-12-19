"use client";

import { useAuth } from "@/lib/auth";
import { useTheme } from "@/lib/theme";
import type { ThemePreference } from "@/lib/theme";

import { Card, StatusBadge } from "@/components/ui";

const OPTIONS: { id: ThemePreference; label: string; hint: string }[] = [
  { id: "system", label: "System", hint: "Follow the operating system setting." },
  { id: "light", label: "Light", hint: "Bright background, for daylight and projectors." },
  { id: "dark", label: "Dark", hint: "Low-glare, for a dim ops room." },
];

const ROLE_COLORS: Record<string, string> = {
  admin: "Gold",
  analyst: "Blue",
  viewer: "Slate",
};

export function AppearanceSection() {
  const { preference, resolved, setPreference } = useTheme();
  const { user } = useAuth();

  return (
    <div className="section-stack">
      <Card title="Theme" subtitle="Applies immediately and is remembered in this browser.">
        <div className="button-row">
          {OPTIONS.map((option) => (
            <button
              key={option.id}
              type="button"
              className={`button ${preference === option.id ? "button-primary" : ""}`}
              onClick={() => setPreference(option.id)}
            >
              {option.label}
            </button>
          ))}
        </div>
        <p className="muted-text">
          Currently showing the <strong>{resolved}</strong> theme
          {preference === "system" ? " (following the system)" : ""}. {OPTIONS.find((o) => o.id === preference)?.hint}
        </p>
      </Card>

      <Card title="Your role colour" subtitle="The interface accent tells you at a glance who is signed in.">
        <p className="muted-text">
          Signed in as <strong>{user?.full_name}</strong> with the{" "}
          <StatusBadge status={user?.role ?? "viewer"} /> role, so the accent is{" "}
          <strong>{ROLE_COLORS[user?.role ?? "viewer"]}</strong>. Administrators get gold,
          analysts blue, and viewers slate.
        </p>
      </Card>
    </div>
  );
}
