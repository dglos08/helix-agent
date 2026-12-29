#!/usr/bin/env bash
# Run as the normal deployment user on helix-ai-01: bash prepare.sh
set -euo pipefail
umask 077

if [[ $(id -u) -eq 0 ]]; then
  echo 'Run this as your normal account; it uses sudo only for Docker.' >&2
  exit 1
fi

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if [[ -e .env ]]; then
  echo '.env already exists. Keep its image pin, or review and move it aside before rebuilding.' >&2
  exit 1
fi

config_dir="$HOME/.config/helix-agent"
audit_dir="$PWD/audit"
for directory in "$config_dir" "$audit_dir"; do
  case "$directory" in
    *\'*|*\$*|*$'\n'*|*$'\r'*)
      echo 'Runtime paths must not contain quotes, dollar signs or newlines.' >&2
      exit 1
      ;;
  esac
done

test -s "$config_dir/ca.crt"
test -s "$config_dir/token"
if [[ $(stat -c '%a' "$config_dir/token") != 600 ]]; then
  echo 'Set the token file permissions to 600 before preparing the runtime.' >&2
  exit 1
fi
mkdir -p -- "$audit_dir"
chmod 700 "$audit_dir"

sudo docker compose version
test "$(sudo docker inspect --format '{{.State.Running}}' ollama)" = true

# Use the reviewed default pin from source for both pull and build.
python_base=$(awk -F= '$1 == "ARG PYTHON_BASE" {print $2; exit}' Dockerfile)
if [[ ! "$python_base" =~ ^python@sha256:[a-f0-9]{64}$ ]]; then
  echo 'Dockerfile must define an immutable official Python base digest.' >&2
  exit 1
fi
sudo docker pull "$python_base"

sudo docker build --build-arg "PYTHON_BASE=$python_base" -t helix-agent:0.1.8 .
image_id=$(sudo docker image inspect helix-agent:0.1.8 --format '{{.Id}}')
if [[ ! "$image_id" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo 'Could not resolve the built agent image ID.' >&2
  exit 1
fi

{
  printf 'HELIX_AGENT_IMAGE=%s\n' "$image_id"
  printf 'HELIX_AGENT_UID=%s\n' "$(id -u)"
  printf 'HELIX_AGENT_GID=%s\n' "$(id -g)"
  printf "HELIX_AGENT_CONFIG_DIR='%s'\n" "$config_dir"
  printf "HELIX_AGENT_AUDIT_DIR='%s'\n" "$audit_dir"
  printf 'HELIX_AGENT_PYTHON_BASE=%s\n' "$python_base"
} > .env.tmp
chmod 600 .env.tmp
mv -- .env.tmp .env

sudo docker compose config --quiet
echo 'Runtime prepared. Next: sudo docker compose run --rm agent --check'
