#!/usr/bin/env bash

set -euo pipefail

main() {
  local root image version platforms manifest
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

  image="$(awk '$1 == "module" { sub(/^github\.com/, "ghcr.io", $2); print tolower($2); exit }' "${root}/go.mod")"
  [[ -n "${image}" ]] || { echo "can't compute image name" >&2 ; exit 1; }

  version="${1:-}"
  [[ -n "${version}" ]] || { echo "can't get version" >&2 ; exit 1; }

  if git -C "${root}" rev-parse --quiet --verify "refs/tags/${version}" >/dev/null; then
    echo "tag ${version} already exists" >&2
    exit 1
  fi

  platforms="${PLATFORMS:-linux/amd64,linux/arm64}"
  manifest="${image}:${version}"

  podman manifest create "${manifest}"

  podman build --file "${root}/build/Containerfile" \
    --platform "${platforms}" \
    --manifest "${manifest}" \
    "${root}"

  podman manifest push "${manifest}" "${manifest}"
  podman manifest push "${manifest}" "${image}:latest"

  git -C "${root}" tag "${version}"
  git -C "${root}" push origin "refs/tags/${version}"

  (cd "${root}" && gh release create "${version}" --verify-tag --generate-notes --title "${version}")
}

main "${@}"
