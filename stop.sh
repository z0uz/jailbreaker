#!/bin/bash
echo "🛑 Shutting down Jailbreaker Framework..."

kill_process_group() {
    local pid="$1"
    # Try the process group first (services are started with setsid).
    kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
}

# Kill Backend
if [ -f .jailbreaker_api.pid ]; then
    API_PID=$(cat .jailbreaker_api.pid)
    echo "Killing Backend API (PID $API_PID)..."
    kill_process_group "$API_PID"
    rm -f .jailbreaker_api.pid
else
    echo "Backend API PID not found. (Maybe it's already stopped?)"
fi

# Kill Frontend
if [ -f .jailbreaker_frontend.pid ]; then
    FRONTEND_PID=$(cat .jailbreaker_frontend.pid)
    echo "Killing Frontend Dashboard (PID $FRONTEND_PID)..."
    kill_process_group "$FRONTEND_PID"
    rm -f .jailbreaker_frontend.pid
else
    echo "Frontend Dashboard PID not found."
fi

echo "✅ All Jailbreaker services stopped successfully."
