#!/bin/sh
# Start the local control panel. sudo is used only because zapret2 changes
# firewall rules; the panel itself binds to 127.0.0.1 only.
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
SERVER="$SCRIPT_DIR/server.py"

if [ ! -f "$SERVER" ]; then
    echo "Не найден файл панели: $SERVER" >&2
    exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "Для панели нужен Python 3. Установите его и запустите этот файл снова." >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    if ! command -v sudo >/dev/null 2>&1; then
        echo "Для управления firewall нужны права root. Запустите через sudo или от root." >&2
        exit 1
    fi
    echo "Запрашиваю права root для локальной панели…"
    exec sudo -- python3 "$SERVER"
fi

exec python3 "$SERVER"
