export function parseList(value: string): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const part of value.split(/[\n,]+/)) {
    const trimmed = part.trim();
    if (!trimmed) {
      continue;
    }
    const key = trimmed.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      result.push(trimmed);
    }
  }
  return result;
}

/** Parse a comma/newline separated port list. Returns null when any entry is invalid. */
export function parsePorts(value: string): number[] | null {
  const ports: number[] = [];
  for (const part of value.split(/[\n,]+/)) {
    const trimmed = part.trim();
    if (!trimmed) {
      continue;
    }
    if (!/^\d+$/.test(trimmed)) {
      return null;
    }
    const port = Number(trimmed);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return null;
    }
    if (!ports.includes(port)) {
      ports.push(port);
    }
  }
  return ports.sort((a, b) => a - b);
}

function pad(value: number): string {
  return String(value).padStart(2, "0");
}

/** Format a Date as a value accepted by <input type="datetime-local"> in local time. */
export function toLocalInputValue(date: Date): string {
  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}`
  );
}

export function localInputToIso(value: string): string {
  if (!value) {
    return "";
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString();
}

function parseApiDate(value: string): Date | null {
  if (!value) {
    return null;
  }
  const hasZone = /(?:[zZ]|[+-]\d{2}:\d{2})$/.test(value);
  const date = new Date(hasZone ? value : `${value}Z`);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function formatDateTime(value: string, language: string): string {
  const date = parseApiDate(value);
  if (!date) {
    return value;
  }
  const locale = language.toLowerCase().startsWith("cs") ? "cs-CZ" : "en-US";
  return new Intl.DateTimeFormat(locale, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

export function formatTime(value: string, language: string): string {
  const date = parseApiDate(value);
  if (!date) {
    return value;
  }
  const locale = language.toLowerCase().startsWith("cs") ? "cs-CZ" : "en-US";
  return new Intl.DateTimeFormat(locale, {
    dateStyle: "medium",
    timeStyle: "medium",
  }).format(date);
}

export function truncateList(items: string[], limit = 3): { visible: string[]; more: number } {
  return { visible: items.slice(0, limit), more: Math.max(0, items.length - limit) };
}
