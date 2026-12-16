/** Formatting helpers shared by dashboard views. All calls run client-side. */

const EMPTY = "\u2014";

export function formatTimestamp(value: string | null | undefined): string {
  if (!value) return EMPTY;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return EMPTY;
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return EMPTY;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return EMPTY;
  return date.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
  });
}

export function formatRelative(value: string | null | undefined): string {
  if (!value) return EMPTY;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return EMPTY;

  const deltaSeconds = Math.round((Date.now() - date.getTime()) / 1000);
  const future = deltaSeconds < 0;
  const absolute = Math.abs(deltaSeconds);

  let text: string;
  if (absolute < 5) text = "just now";
  else if (absolute < 60) text = `${absolute}s`;
  else if (absolute < 3600) text = `${Math.floor(absolute / 60)}m`;
  else if (absolute < 86400) text = `${Math.floor(absolute / 3600)}h`;
  else text = `${Math.floor(absolute / 86400)}d`;

  if (text === "just now") return text;
  return future ? `in ${text}` : `${text} ago`;
}

export function formatUptime(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || Number.isNaN(seconds)) {
    return EMPTY;
  }
  const total = Math.max(0, Math.floor(seconds));
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);

  if (days > 0) return `${days}d ${hours}h ${minutes}m`;
  if (hours > 0) return `${hours}h ${minutes}m`;
  return `${minutes}m`;
}

export function formatPercent(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) {
    return EMPTY;
  }
  return `${value.toFixed(1)}%`;
}

export function formatCount(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) {
    return EMPTY;
  }
  return value.toLocaleString();
}

export function formatDuration(seconds: number): string {
  if (seconds < 60) return `${seconds} seconds`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
  return `${Math.round(seconds / 86400)} days`;
}

/** Compact one-line preview of an event payload for table cells. */
export function summarizePayload(payload: Record<string, unknown>): string {
  const entries = Object.entries(payload ?? {});
  if (entries.length === 0) return EMPTY;

  const shown = entries.slice(0, 3).map(([key, value]) => {
    let rendered: string;
    if (value === null || value === undefined) rendered = "\u2014";
    else if (typeof value === "string") rendered = value;
    else if (typeof value === "number" || typeof value === "boolean") {
      rendered = String(value);
    } else {
      rendered = JSON.stringify(value);
    }
    if (rendered.length > 60) rendered = `${rendered.slice(0, 57)}...`;
    return `${key}=${rendered}`;
  });

  const suffix = entries.length > shown.length ? " \u2026" : "";
  return `${shown.join("  ")}${suffix}`;
}
