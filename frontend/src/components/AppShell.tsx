"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import type { ReactNode } from "react";

import { useAuth } from "@/lib/auth";

import { ChatWidget } from "./ChatWidget";
import { RoleBadge } from "./ui";

interface NavItem {
  href: string;
  label: string;
  /** Exact match only (used for the overview root path). */
  exact?: boolean;
  /** Roles that may see this item. Omitted = every signed-in role. */
  roles?: string[];
}

const NAV_ITEMS: NavItem[] = [
  { href: "/", label: "Overview", exact: true },
  { href: "/endpoints", label: "Endpoints" },
  { href: "/events", label: "Events" },
  { href: "/alerts", label: "Alerts" },
  { href: "/incidents", label: "Incidents" },
  { href: "/hunting", label: "Hunting" },
  { href: "/investigation", label: "Investigation" },
  { href: "/response", label: "Response" },
  { href: "/console", label: "Console" },
  { href: "/forensics", label: "Forensics" },
  { href: "/playbooks", label: "Playbooks" },
  { href: "/integrations", label: "Integrations" },
  { href: "/ai", label: "AI Help", roles: ["admin", "analyst"] },
  { href: "/guide", label: "Guide" },
  { href: "/enterprise", label: "Enterprise" },
  { href: "/settings", label: "Settings" },
];

function titleForPath(pathname: string): string {
  if (pathname === "/") return "Overview";
  if (pathname.startsWith("/endpoints/")) return "Endpoint detail";
  const match = NAV_ITEMS.find(
    (item) => item.href !== "/" && pathname.startsWith(item.href),
  );
  return match?.label ?? "TECXE-Defender";
}

function isActive(pathname: string, item: NavItem): boolean {
  if (item.exact) return pathname === item.href;
  return pathname === item.href || pathname.startsWith(`${item.href}/`);
}

export function AppShell({ children }: { children: ReactNode }) {
  const { user, loading, error, logout, refresh } = useAuth();
  const pathname = usePathname();
  const router = useRouter();
  const [navOpen, setNavOpen] = useState(false);

  useEffect(() => {
    if (!loading && !user && !error) {
      router.replace("/login");
    }
  }, [loading, user, error, router]);

  useEffect(() => {
    setNavOpen(false);
  }, [pathname]);

  // Role identity drives the accent colour of the whole shell.
  useEffect(() => {
    if (user) {
      document.documentElement.dataset.role = user.role;
    } else {
      delete document.documentElement.dataset.role;
    }
  }, [user]);

  if (loading) {
    return (
      <div className="boot-screen">
        <span className="spinner" aria-hidden="true" />
        <p>Establishing session</p>
      </div>
    );
  }

  if (!user) {
    return (
      <div className="boot-screen">
        <p className="boot-title">
          {error ? "Session could not be verified" : "Redirecting to sign in"}
        </p>
        {error ? <p className="boot-message">{error}</p> : null}
        <div className="boot-actions">
          <button type="button" className="button" onClick={() => void refresh()}>
            Retry
          </button>
          <Link className="button button-ghost" href="/login">
            Sign in
          </Link>
        </div>
      </div>
    );
  }

  const pageTitle = titleForPath(pathname);

  return (
    <div className={`app-shell${navOpen ? " nav-open" : ""}`}>
      <aside className="sidebar">
        <div className="sidebar-brand">
          <span className="brand-mark" aria-hidden="true" />
          <span className="brand-text">
            <strong>TECXE</strong>
            <span>Defender</span>
          </span>
        </div>

        <nav className="sidebar-nav" aria-label="Primary">
          {NAV_ITEMS.filter((item) => !item.roles || item.roles.includes(user.role)).map((item) => (
            <Link
              key={item.href}
              href={item.href}
              className={`nav-link${isActive(pathname, item) ? " active" : ""}`}
              aria-current={isActive(pathname, item) ? "page" : undefined}
            >
              {item.label}
            </Link>
          ))}
        </nav>

        <div className="sidebar-footer">
          <span className="sidebar-footer-label">TECXE-Defender</span>
          <span className="sidebar-footer-note">Endpoint security operations</span>
        </div>
      </aside>

      <div className="main-column">
        <header className="topbar">
          <button
            type="button"
            className="nav-toggle"
            aria-expanded={navOpen}
            aria-label="Toggle navigation"
            onClick={() => setNavOpen((open) => !open)}
          >
            Menu
          </button>

          <div className="topbar-title">
            <span className="topbar-eyebrow">TECXE-Defender</span>
            <h1>{pageTitle}</h1>
          </div>

          <div className="topbar-user">
            <div className="topbar-identity">
              <span className="topbar-name">{user.full_name}</span>
              <span className="topbar-email">{user.email}</span>
            </div>
            <RoleBadge role={user.role} />
            <button type="button" className="button button-ghost" onClick={logout}>
              Sign out
            </button>
          </div>
        </header>

        <main className="content">{children}</main>
        <ChatWidget />
      </div>

      {navOpen ? (
        <button
          type="button"
          className="nav-scrim"
          aria-label="Close navigation"
          onClick={() => setNavOpen(false)}
        />
      ) : null}
    </div>
  );
}
