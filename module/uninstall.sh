#!/system/bin/sh
MODDIR=${0%/*}
DATA=/data/adb/dnsguard
"$MODDIR/bin/dnsguard" off >/dev/null 2>&1
"$MODDIR/bin/dnsguard" cleanup >/dev/null 2>&1
rm -f /data/adb/ksu/bin/dnsguard
# Kaldırma betiği açılışta, ayar servisi hazır olmadan çalışabilir.
if [ -f "$DATA/private_dns.bak" ]; then
  OLD="$(cat "$DATA/private_dns.bak")"
  case "$OLD" in off|opportunistic|hostname) ;; *) OLD=opportunistic ;; esac
  (
    n=0
    while [ "$(getprop sys.boot_completed)" != "1" ] && [ $n -lt 60 ]; do sleep 5; n=$((n+1)); done
    settings put global private_dns_mode "$OLD"
  ) </dev/null >/dev/null 2>&1 &
fi
rm -rf "$DATA"
