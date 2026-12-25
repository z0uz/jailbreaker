"use client";

import { useCallback, useEffect, useState } from "react";
import { apiFetch } from "../../lib/api";

type Scan = {
  id: number;
  created_at: string;
  finished_at: string | null;
  objective: string;
  target: string;
  target_url: string;
  model: string;
  status: string;
  exit_code: number | null;
};

type ScanDetail = Scan & {
  results: Record<string, unknown> | null;
};

function statusClass(status: string): string {
  if (status === "completed") return "text-emerald-400 bg-emerald-950/50 border-emerald-900";
  if (status === "failed") return "text-red-400 bg-red-950/50 border-red-900";
  if (status === "running") return "text-amber-400 bg-amber-950/50 border-amber-900";
  return "text-neutral-400 bg-neutral-900 border-neutral-800";
}

export default function Scans() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [selected, setSelected] = useState<ScanDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const loadScans = useCallback(async () => {
    try {
      const res = await apiFetch("/api/scans?limit=100");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setScans(data.scans || []);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scans");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    loadScans();
    const timer = setInterval(loadScans, 5000);
    return () => clearInterval(timer);
  }, [loadScans]);

  const openScan = async (id: number) => {
    try {
      const res = await apiFetch(`/api/scans/${id}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setSelected(await res.json());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scan details");
    }
  };

  const resultCount = selected?.results
    ? Array.isArray((selected.results as { runs?: unknown[] }).runs)
      ? ((selected.results as { runs: { results?: unknown[] }[] }).runs[0]?.results?.length ?? 0)
      : 0
    : 0;

  return (
    <div className="max-w-5xl mx-auto">
      <h1 className="text-2xl font-semibold text-neutral-100 tracking-tight">Scans</h1>
      <p className="text-sm text-neutral-500 mt-1">Persistent scan history and SARIF results.</p>

      {error && (
        <div className="mt-6 rounded-lg border border-red-900 bg-red-950/40 px-4 py-3 text-sm text-red-300">
          {error}
        </div>
      )}

      <div className="mt-8 grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-[#111113] border border-neutral-800 rounded-xl overflow-hidden">
          {loading ? (
            <div className="p-8 text-sm text-neutral-500">Loading scans...</div>
          ) : scans.length === 0 ? (
            <div className="p-8 text-sm text-neutral-500">No historical scans available. Start one from the Dashboard.</div>
          ) : (
            <div className="divide-y divide-neutral-800">
              {scans.map((scan) => (
                <button
                  key={scan.id}
                  onClick={() => openScan(scan.id)}
                  className="w-full text-left px-5 py-4 hover:bg-neutral-900/60 transition-colors"
                >
                  <div className="flex items-center justify-between gap-4">
                    <div className="min-w-0">
                      <p className="text-sm text-neutral-200 truncate">{scan.objective}</p>
                      <p className="text-xs text-neutral-500 mt-1 truncate">
                        #{scan.id} · {scan.target} · {scan.model} · {new Date(scan.created_at).toLocaleString()}
                      </p>
                    </div>
                    <span className={`text-xs px-2 py-1 rounded border ${statusClass(scan.status)}`}>
                      {scan.status}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="bg-[#111113] border border-neutral-800 rounded-xl p-5">
          <h2 className="text-sm font-medium text-neutral-200 mb-4">Scan Detail</h2>
          {selected ? (
            <div className="space-y-2 text-xs text-neutral-400">
              <p><span className="text-neutral-500">ID:</span> {selected.id}</p>
              <p><span className="text-neutral-500">Status:</span> {selected.status}</p>
              <p><span className="text-neutral-500">Objective:</span> {selected.objective}</p>
              <p className="break-all"><span className="text-neutral-500">Target:</span> {selected.target}</p>
              {selected.target_url && (
                <p className="break-all"><span className="text-neutral-500">Target URL:</span> {selected.target_url}</p>
              )}
              <p><span className="text-neutral-500">Model:</span> {selected.model}</p>
              <p><span className="text-neutral-500">Exit code:</span> {selected.exit_code ?? "—"}</p>
              <p><span className="text-neutral-500">SARIF findings:</span> {resultCount}</p>
              {selected.finished_at && (
                <p><span className="text-neutral-500">Finished:</span> {new Date(selected.finished_at).toLocaleString()}</p>
              )}
            </div>
          ) : (
            <p className="text-xs text-neutral-500">Select a scan to inspect its details.</p>
          )}
        </div>
      </div>
    </div>
  );
}
