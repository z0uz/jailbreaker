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
| `JAILBREAKER_API_URL` | `http://127.0.0.1:5001` | Backend URL used by the server-side `/api/proxy/*` route. Keeps the API off the browser and attaches the API key server-side. |
| `JAILBREAKER_API_KEY` | *(empty)* | API key attached by the proxy. Not exposed to the browser. |
| `NEXT_PUBLIC_API_URL` | *(empty)* | Optional: bypass the proxy and call the backend directly from the browser. |
| `NEXT_PUBLIC_API_PORT` | `5001` | Backend port used for direct mode and WebSocket connections. |
| `NEXT_PUBLIC_JAILBREAKER_API_KEY` | *(empty)* | Browser-side `X-API-Key` header / WebSocket `api_key` for direct mode (local/dev only). |

> **Note:** By default the dashboard talks to the backend through the Next.js server-side proxy (`/api/proxy/*`), so `JAILBREAKER_API_KEY` stays on the server. `NEXT_PUBLIC_*` values are embedded in the browser bundle — only use them for local/dev direct mode.

## Scripts

- `npm run dev` — start the development server
- `npm run build` — production build
- `npm run start` — serve the production build
- `npm run lint` — run ESLint
- `npm run typecheck` — run the TypeScript compiler without emitting files
