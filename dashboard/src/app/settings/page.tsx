"use client";

import { useEffect, useState } from "react";
import { apiFetch } from "../../lib/api";

type RuntimeConfig = {
  auth_enabled: boolean;
  host: string;
  port: number;
  allowed_root: string;
  db_path: string;
  allowed_origins: string[];
};

export default function Settings() {
  const [config, setConfig] = useState<RuntimeConfig | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const load = async () => {
      try {
        const res = await apiFetch("/api/config");
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        setConfig(await res.json());
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load runtime configuration");
      }
    };
    load();
  }, []);

  const rows: [string, string][] = config
    ? [
        ["Authentication", config.auth_enabled ? "Enabled (X-API-Key required)" : "Disabled (local/dev)"],
        ["Bind address", `${config.host}:${config.port}`],
        ["Allowed scan root", config.allowed_root],
        ["Scan history DB", config.db_path],
        ["Allowed CORS origins", config.allowed_origins.join(", ")],
      ]
    : [];

  return (
    <div className="max-w-4xl mx-auto">
      <h1 className="text-2xl font-semibold text-neutral-100 tracking-tight">Settings</h1>
      <p className="text-sm text-neutral-500 mt-1">Runtime configuration reported by the backend API.</p>

      {error && (
        <div className="mt-6 rounded-lg border border-red-900 bg-red-950/40 px-4 py-3 text-sm text-red-300">
          {error}
        </div>
      )}

      <div className="mt-8 bg-[#111113] border border-neutral-800 rounded-xl p-6">
        {!config && !error ? (
          <p className="text-sm text-neutral-500">Loading runtime configuration...</p>
        ) : config ? (
          <dl className="divide-y divide-neutral-800">
            {rows.map(([label, value]) => (
              <div key={label} className="py-3 flex flex-col md:flex-row md:items-center gap-1">
                <dt className="text-xs uppercase tracking-wide text-neutral-500 md:w-56 shrink-0">{label}</dt>
                <dd className="text-sm text-neutral-200 break-all">{value}</dd>
              </div>
            ))}
          </dl>
        ) : null}
        <p className="mt-6 text-xs text-neutral-500">
          Secrets are read from environment variables on the API host and are never displayed here.
        </p>
      </div>
    </div>
  );
}
