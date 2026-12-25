"use client";

import { useCallback, useEffect, useState } from "react";
import { apiFetch } from "../../lib/api";

type Scan = {
  id: number;
  target: string;
  target_url: string;
  model: string;
  status: string;
  created_at: string;
};

type TargetSummary = {
  key: string;
  target: string;
  targetUrl: string;
  scans: number;
  lastStatus: string;
  lastModel: string;
  lastScan: string;
};

export default function Targets() {
  const [targets, setTargets] = useState<TargetSummary[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const loadTargets = useCallback(async () => {
    try {
      const res = await apiFetch("/api/scans?limit=200");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      const scans: Scan[] = data.scans || [];
      const map = new Map<string, TargetSummary>();
      for (const scan of scans) {
        const key = `${scan.target}::${scan.target_url}`;
        const existing = map.get(key);
        if (existing) {
          existing.scans += 1;
        } else {
          map.set(key, {
            key,
            target: scan.target,
            targetUrl: scan.target_url,
            scans: 1,
            lastStatus: scan.status,
            lastModel: scan.model,
            lastScan: scan.created_at,
          });
        }
      }
      setTargets(Array.from(map.values()));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load targets");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    loadTargets();
  }, [loadTargets]);

  return (
    <div className="max-w-4xl mx-auto">
      <h1 className="text-2xl font-semibold text-neutral-100 tracking-tight">Targets</h1>
      <p className="text-sm text-neutral-500 mt-1">Targets discovered from scan history.</p>

      {error && (
        <div className="mt-6 rounded-lg border border-red-900 bg-red-950/40 px-4 py-3 text-sm text-red-300">
          {error}
        </div>
      )}

      <div className="mt-8 bg-[#111113] border border-neutral-800 rounded-xl overflow-hidden">
        {loading ? (
          <div className="p-8 text-sm text-neutral-500">Loading targets...</div>
        ) : targets.length === 0 ? (
          <div className="p-8 text-sm text-neutral-500">No targets configured yet. Run a scan to populate this list.</div>
        ) : (
          <div className="divide-y divide-neutral-800">
            {targets.map((target) => (
              <div key={target.key} className="px-5 py-4 flex items-center justify-between gap-4">
                <div className="min-w-0">
                  <p className="text-sm text-neutral-200 break-all">{target.target}</p>
                  <p className="text-xs text-neutral-500 mt-1 break-all">
                    {target.targetUrl ? `Endpoint: ${target.targetUrl} · ` : ""}
                    Last model: {target.lastModel} · Last scan: {new Date(target.lastScan).toLocaleString()}
                  </p>
                </div>
                <div className="text-right shrink-0">
                  <span className="text-xs px-2 py-1 rounded border border-neutral-800 bg-neutral-900 text-neutral-300">
                    {target.scans} scan{target.scans === 1 ? "" : "s"}
                  </span>
                  <p className="text-xs text-neutral-500 mt-1">{target.lastStatus}</p>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
