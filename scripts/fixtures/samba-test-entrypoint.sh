#!/bin/sh
set -eu

read_secret() {
  value="$(tr -d '\r\n' < "$1")"
  if [ -z "$value" ] || [ "${#value}" -gt 1024 ]; then
    value=''
    return 1
  fi
  printf '%s' "$value"
  value=''
}

ADMINPASS="$(read_secret /run/pqcscan/admin-password)"
export ADMINPASS
exec /entrypoint.sh
