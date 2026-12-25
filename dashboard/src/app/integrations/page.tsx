const integrations = [
  {
    name: "GitHub Actions — Hybrid SAST",
    description: "Run deterministic or LLM-verified SAST in CI and upload SARIF to the Security tab.",
    snippet: `python sast_scan.py --target ./src --output results.sarif --no-verify`,
  },
  {
    name: "CI Gate — LLM Red Team",
    description: "Run the red-team CLI against a staging chatbot and fail the build on successful jailbreaks.",
    snippet: `python red_team.py --target-url "$CHATBOT_URL" --heuristic-only \\
  --obfuscations none --canary "$CANARY" \\
  --output redteam.sarif --fail-on-findings`,
  },
  {
    name: "REST API — Scan History",
    description: "Query persisted scan history and SARIF results from your own tooling.",
    snippet: `curl -H "X-API-Key: $KEY" http://localhost:5001/api/scans`,
  },
  {
    name: "Docker Compose — Full Stack",
    description: "Run API, dashboard, and scan history persistence with one command.",
    snippet: `docker compose up --build`,
  },
];

export default function Integrations() {
  return (
    <div className="max-w-4xl mx-auto">
      <h1 className="text-2xl font-semibold text-neutral-100 tracking-tight">Integrations</h1>
      <p className="text-sm text-neutral-500 mt-1">Connect Jailbreaker to your CI/CD pipelines and automation.</p>

      <div className="mt-8 grid grid-cols-1 gap-4">
        {integrations.map((item) => (
          <div key={item.name} className="bg-[#111113] border border-neutral-800 rounded-xl p-5">
            <h2 className="text-sm font-medium text-neutral-200">{item.name}</h2>
            <p className="text-xs text-neutral-500 mt-1">{item.description}</p>
            <pre className="mt-3 overflow-x-auto rounded-lg bg-[#09090b] border border-neutral-800 p-3 text-xs text-neutral-300">
              <code>{item.snippet}</code>
            </pre>
          </div>
        ))}
      </div>
    </div>
  );
}
