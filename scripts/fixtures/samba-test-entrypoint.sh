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
  mkdir -p /var/lib/samba/private/tls
  cp /run/pqcscan/source-tls/ca.pem /var/lib/samba/private/tls/ca.pem
  cp /run/pqcscan/source-tls/cert.pem /var/lib/samba/private/tls/cert.pem
  cp /run/pqcscan/source-tls/key.pem /var/lib/samba/private/tls/key.pem
  chown root:root /var/lib/samba/private/tls/ca.pem /var/lib/samba/private/tls/cert.pem /var/lib/samba/private/tls/key.pem
  chmod 0644 /var/lib/samba/private/tls/ca.pem /var/lib/samba/private/tls/cert.pem
  chmod 0600 /var/lib/samba/private/tls/key.pem
  sed -e '/^\[global\]/a\
\tserver services = ldap cldap\
\tdisable netbios = yes\
\tload printers = no\
\ttls enabled = yes\
\ttls cafile = /var/lib/samba/private/tls/ca.pem\
\ttls certfile = /var/lib/samba/private/tls/cert.pem\
\ttls keyfile = /var/lib/samba/private/tls/key.pem' \
    -e '/\tdns forwarder =/d' -i /etc/samba/smb.conf
fi

exec /entrypoint.sh
