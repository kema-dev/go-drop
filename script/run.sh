#!/usr/bin/env bash

set -euo pipefail

main() {
  local root engine image state token cert key san
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  engine="${KEMA_CONTAINER_EXECUTABLE_NAME:-podman}"

  image="$(awk '$1 == "module" { sub(/^github\.com/, "ghcr.io", $2); print tolower($2); exit }' "${root}/go.mod")"
  [[ -n "${image}" ]] || { echo "can't compute image name" >&2 ; exit 1; }

  state="${KEMA_DROP_STATE_PATH:-${XDG_STATE_HOME:-${HOME}/.local/state}/go-drop}"
  install -d -m 700 "${state}"

  # The token is generated once and reused, so clients keep working across runs.
  token="${KEMA_DROP_TOKEN:-}"
  if [[ -z "${token}" ]]; then
    if [[ ! -s "${state}/token" ]]; then
      (umask 077 && openssl rand -hex 32 > "${state}/token")
    fi
    token="$(<"${state}/token")"
  fi

  cert="${KEMA_DROP_TLS_CERT:-}"
  key="${KEMA_DROP_TLS_KEY:-}"
  if [[ -z "${cert}" && -z "${key}" ]]; then
    cert="${state}/cert.pem"
    key="${state}/key.pem"

    if ! openssl x509 -checkend 86400 -noout -in "${cert}" 2>/dev/null || [[ ! -s "${key}" ]]; then
      san="${KEMA_DROP_TLS_SAN:-DNS:localhost,IP:127.0.0.1,IP:::1}"
      (umask 077 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -days 365 -subj /CN=drop -addext "subjectAltName=${san}" \
        -keyout "${key}" -out "${cert}")
    fi
  elif [[ -z "${cert}" || -z "${key}" ]]; then
    echo "KEMA_DROP_TLS_CERT and KEMA_DROP_TLS_KEY must be set together" >&2
    exit 1
  fi

  cert="$(realpath "${cert}")"
  key="$(realpath "${key}")"

  local -a run_args=(--rm --name go-drop --network host --user "$(id -u):$(id -g)")

  if [[ "${engine}" == *podman* ]]; then
    run_args+=(--userns=keep-id)
  fi

  "${engine}" build --tag "${image}:latest" --file "${root}/build/Containerfile" "${root}"

  echo "token: ${KEMA_DROP_TOKEN:+<KEMA_DROP_TOKEN>}${KEMA_DROP_TOKEN:-${state}/token}" >&2

  # --env TOKEN without a value inherits it, so the token never shows in the process list.
  export TOKEN="${token}"

  exec "${engine}" run "${run_args[@]}" \
    --env TOKEN \
    --env TLS_CERT=/tls/cert.pem \
    --env TLS_KEY=/tls/key.pem \
    --env ADDR="${KEMA_DROP_BIND_ADDR:-:8000}" \
    -v "${cert}:/tls/cert.pem:ro,Z" \
    -v "${key}:/tls/key.pem:ro,Z" \
    -v "${KEMA_DROP_BASE_PATH:-${HOME}/Downloads}:/data:Z" \
    "${image}:latest"
}

main
