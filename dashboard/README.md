# Jailbreaker Dashboard

Next.js (App Router, TypeScript, Tailwind CSS) frontend for the Jailbreaker security suite.

## Running the full stack

From the repository root:

```bash
./start.sh   # starts FastAPI API on :5001 and this dashboard on :3000
./stop.sh    # stops both services
```

Or run the pieces manually:

```bash
# terminal 1 (repo root)
python3 api.py

# terminal 2 (dashboard/)
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).

## Environment variables

Copy `.env.example` to `.env.local` and adjust as needed:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `NEXT_PUBLIC_API_URL` | *(empty)* | Full backend base URL, e.g. `http://localhost:5001`. When empty, the dashboard derives it from the current hostname. |
| `NEXT_PUBLIC_API_PORT` | `5001` | Backend port used when `NEXT_PUBLIC_API_URL` is not set. |
| `NEXT_PUBLIC_JAILBREAKER_API_KEY` | *(empty)* | Value for the `X-API-Key` header and WebSocket `api_key` query parameter. Must match the backend's `JAILBREAKER_API_KEY`. |

> **Note:** `NEXT_PUBLIC_*` values are embedded in the browser bundle. Only use the API key variable for local/dev setups — do not expose a production secret in a public deployment.

## Scripts

- `npm run dev` — start the development server
- `npm run build` — production build
- `npm run start` — serve the production build
- `npm run lint` — run ESLint
- `npm run typecheck` — run the TypeScript compiler without emitting files
