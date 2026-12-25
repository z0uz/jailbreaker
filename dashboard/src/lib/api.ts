const DIRECT_API_URL = (process.env.NEXT_PUBLIC_API_URL || "").replace(/\/$/, "");
const CLIENT_API_KEY = process.env.NEXT_PUBLIC_JAILBREAKER_API_KEY || "";

export function apiBase(): string {
  if (typeof window === "undefined") return "";
  return DIRECT_API_URL || "/api/proxy";
}

export function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (CLIENT_API_KEY) headers.set("X-API-Key", CLIENT_API_KEY);
  return fetch(`${apiBase()}${path}`, { ...init, headers });
}
