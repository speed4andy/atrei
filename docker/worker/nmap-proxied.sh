#!/bin/sh
# Run nmap TCP connect scans through the ATREI egress gateway.
#
# Nmap's native --proxies option does not cover the port-scanning phase, so the sandbox
# uses proxychains-ng (LD_PRELOAD connect() interposition) to route every TCP connect()
# through an HTTP CONNECT tunnel to the gateway. The gateway still validates the target,
# port and resolved address for every tunnel; nothing bypasses the scope policy.
set -eu

proxy="${HTTP_PROXY:-${http_proxy:-}}"
case "$proxy" in
  http://*:*) ;;
  *)
    echo "nmap-proxied: HTTP_PROXY must be set to http://host:port" >&2
    exit 2
    ;;
esac

hostport="${proxy#http://}"
hostport="${hostport%%/*}"
host="${hostport%:*}"
port="${hostport##*:}"
case "$host" in
  \[*\])
    host="${host#\[}"
    host="${host%\]}"
    ;;
esac
case "$port" in
  ""|*[!0-9]*)
    echo "nmap-proxied: invalid proxy port" >&2
    exit 2
    ;;
esac

conf="/tmp/atrei-proxychains.$$.conf"
printf 'strict_chain\nproxy_dns\n[ProxyList]\nhttp %s %s\n' "$host" "$port" > "$conf"
exec /usr/bin/proxychains4 -q -f "$conf" /usr/bin/nmap "$@"
