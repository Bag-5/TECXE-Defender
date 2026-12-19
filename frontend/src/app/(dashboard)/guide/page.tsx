"use client";

import Link from "next/link";

import { useAuth } from "@/lib/auth";

import { Card, PageHeader } from "@/components/ui";

interface Capability {
  label: string;
  detail: string;
}

interface RoleGuide {
  id: string;
  name: string;
  tagline: string;
  can: Capability[];
  cannot: string[];
}

const ROLES: RoleGuide[] = [
  {
    id: "admin",
    name: "Administrator",
    tagline: "Runs the platform: people, settings, approvals, and the audit record.",
    can: [
      { label: "Manage people", detail: "Create operators, change roles, deactivate accounts, issue enrollment codes for new computers." },
      { label: "Approve dangerous actions", detail: "Approve evidence collection, live playbook steps, and response actions that need a second pair of eyes." },
      { label: "Configure the platform", detail: "Notification channels, ticketing, SIEM export, retention, API keys, AI settings, SSO, MFA policy." },
      { label: "Company-wide views", detail: "Tenants, computer groups, shared policy profiles, compliance reports, SOC and executive dashboards." },
      { label: "Prove what happened", detail: "Verify the tamper-evident audit chain and read every recorded administrative action." },
    ],
    cannot: [
      "Cannot bypass the audit log: every action is recorded, including their own.",
      "Cannot approve their own two-person rules when self-approval is disabled.",
    ],
  },
  {
    id: "analyst",
    name: "Analyst",
    tagline: "The security operator who chases warnings from first signal to containment.",
    can: [
      { label: "Triage warnings", detail: "Read alerts, change their status, ask the AI helper to explain one." },
      { label: "Investigate a case", detail: "Group related warnings into an incident, add notes, follow the timeline and process trees." },
      { label: "Hunt", detail: "Search all activity reports with the query language and save useful searches for the team." },
      { label: "Respond", detail: "Propose response actions, run playbooks in dry-run, open a read-only console session, request evidence collection." },
      { label: "Write things down", detail: "Draft incident reports, create tickets, run SIEM exports, call the AI helper." },
    ],
    cannot: [
      "Cannot manage users, tenants, or API keys.",
      "Cannot approve evidence collection, live playbook steps, or two-person response policies.",
      "Cannot verify or read the audit chain or manage SSO.",
    ],
  },
  {
    id: "viewer",
    name: "Viewer",
    tagline: "Read-only oversight: auditors, executives, and trainees who need visibility without risk.",
    can: [
      { label: "Read everything operational", detail: "Endpoints, events, alerts, incidents, hunts (read only), response history, console/forensics/playbook records." },
      { label: "See the reports", detail: "Compliance reports, SOC and executive dashboards." },
    ],
    cannot: [
      "Cannot change anything: no alert edits, no notes, no hunts saved, no responses proposed.",
      "Cannot use the AI helper, run hunts, or open console and collection workflows.",
      "Cannot see API keys, tenants, SSO providers, or the audit chain.",
    ],
  },
];

const WORKFLOW: { step: string; who: string; what: string }[] = [
  { step: "1 · Protect the computers", who: "Admin", what: "Install the agent on each computer with a one-time enrollment code, then manage updates from the platform." },
  { step: "2 · Watch the activity", who: "Agent + platform", what: "The agent reports what happens (programs, sign-ins, network, files) and fixed rules turn suspicious patterns into warnings." },
  { step: "3 · Understand the warning", who: "Analyst", what: "Read the alert, open the computer's timeline and process tree, hunt for related activity, ask the AI helper for an explanation." },
  { step: "4 · Decide what to do", who: "Analyst proposes, Admin approves", what: "Isolate the computer, stop a process, quarantine a file. Policy decides whether it runs automatically, needs approval, or is manual only." },
  { step: "5 · Gather proof", who: "Analyst requests, Admin approves", what: "Collect specific evidence files with fingerprints and chain of custody for the investigation or legal record." },
  { step: "6 · Close the loop", who: "Analyst + Admin", what: "Resolve the incident, write the report, sync the ticket, and let the audit chain record everything that was done." },
];

export default function GuidePage() {
  const { user } = useAuth();

  return (
    <div className="page-stack">
      <PageHeader
        title="Guide"
        description="Plain-English map of what this system does, who does what, and how the pieces fit together."
      />

      <Card title="What TECXE-Defender is" subtitle="One sentence: it watches your computers, warns you when something looks wrong, and helps you safely investigate and respond.">
        <p className="body-text">
          Small programs (“agents”) run on each computer and send activity reports to a central
          server. Fixed rules on that server turn suspicious activity into warnings. People then
          investigate those warnings, decide on a response, and everything they do is recorded in a
          tamper-evident log so the whole story can be checked later.
        </p>
      </Card>

      <Card title="How the work flows" subtitle="From a fresh computer to a closed case.">
        <div className="section-stack">
          {WORKFLOW.map((item) => (
            <div key={item.step} className="list-card-main">
              <strong>{item.step}</strong>
              <span className="cell-sub">Who: {item.who}</span>
              <p className="muted-text">{item.what}</p>
            </div>
          ))}
        </div>
      </Card>

      <Card title="The three roles" subtitle={`You are signed in as ${user?.role ?? "unknown"}. Each role sees only the tools it is allowed to use.`}>
        <div className="section-stack">
          {ROLES.map((role) => (
            <div key={role.id} className="card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">
                    {role.name}
                    {user?.role === role.id ? " (you)" : ""}
                  </h3>
                  <p className="card-subtitle">{role.tagline}</p>
                </div>
              </div>
              <div className="card-body">
                <h4 className="section-heading">Can</h4>
                <ul>
                  {role.can.map((capability) => (
                    <li key={capability.label} className="list-card-main">
                      <strong>{capability.label}</strong>
                      <span className="cell-sub">{capability.detail}</span>
                    </li>
                  ))}
                </ul>
                <h4 className="section-heading">Cannot</h4>
                <ul>
                  {role.cannot.map((line) => (
                    <li key={line} className="muted-text">
                      {line}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          ))}
        </div>
      </Card>

      <Card title="Where to go next">
        <ul>
          <li>
            New here? Start with <Link className="table-link" href="/">Overview</Link> to see the fleet health.
          </li>
          <li>
            A warning came in? Open <Link className="table-link" href="/alerts">Alerts</Link>, then <Link className="table-link" href="/investigation">Investigation</Link>.
          </li>
          <li>
            Questions like “what connected to this host yesterday”? Use <Link className="table-link" href="/hunting">Hunting</Link>.
          </li>
          <li>
            Need to act on a computer? <Link className="table-link" href="/response">Response</Link>, <Link className="table-link" href="/console">Console</Link>, or <Link className="table-link" href="/forensics">Forensics</Link>.
          </li>
          <li>
            Auditor or manager? <Link className="table-link" href="/enterprise">Enterprise</Link> has the compliance paperwork and dashboards.
          </li>
        </ul>
      </Card>
    </div>
  );
}
