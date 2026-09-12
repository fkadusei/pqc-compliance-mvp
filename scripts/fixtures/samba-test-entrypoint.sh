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

if [ "${REALM:-}" != 'PQCSCAN.TEST' ] || [ "${DOMAIN:-}" != 'PQCSCAN' ]; then
  ADMINPASS=''
  echo 'error: unexpected Samba test realm or domain' >&2
  exit 1
fi

if [ ! -f /etc/samba/smb.conf ]; then
  samba-tool domain provision --realm="$REALM" --domain="$DOMAIN" --adminpass="$ADMINPASS"
  sed -e '/^\[global\]/a\
\tserver services = ldap cldap\
\tdisable netbios = yes\
\tload printers = no\
\ttls enabled = yes\
\ttls cafile = /run/pqcscan/tls/ca.pem\
\ttls certfile = /run/pqcscan/tls/cert.pem\
\ttls keyfile = /run/pqcscan/tls/key.pem' \
    -e '/\tdns forwarder =/d' -i /etc/samba/smb.conf
fi

exec /entrypoint.sh
