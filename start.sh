#!/usr/bin/env bash
# Repo Guardian — arranque en un Sprite de Fly.io (Hack-mas 2026).
# Descubre el id de conexión del conector GitHub de Sprites y levanta
# el agente. Sin conector, arranca en fallback público y lo dice en el
# recibo (nunca finge una llamada al conector). Sin tarjeta ni claves:
# la credencial vive en el gateway de Sprites, no en la máquina.
set -euo pipefail
cd "$(dirname "$0")"

if [ -z "${GITHUB_CONNECTION_ID:-}" ] && command -v sprite-env >/dev/null 2>&1; then
  # `sprite-env connectors find github` imprime el id de conexión;
  # nos quedamos con el primer token que parezca un id.
  found="$(sprite-env connectors find github 2>/dev/null | grep -Eo '[A-Za-z0-9_-]{8,}' | head -n1 || true)"
  if [ -n "${found}" ]; then
    export GITHUB_CONNECTION_ID="${found}"
    echo "Conector GitHub de Sprites: ${GITHUB_CONNECTION_ID}"
  else
    echo "AVISO: sprite-env no devolvió conexión GitHub; fallback público." >&2
  fi
fi

export PORT="${PORT:-8080}"
exec python3 guardian.py
