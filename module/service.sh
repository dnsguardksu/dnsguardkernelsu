#!/system/bin/sh
MODDIR=${0%/*}
DATA=/data/adb/dnsguard
mkdir -p "$DATA/run" "$DATA/log"
[ -d /data/adb/ksu/bin ] && ln -sf "$MODDIR/bin/dnsguard" /data/adb/ksu/bin/dnsguard 2>/dev/null
setsid sh "$MODDIR/watchdog.sh" </dev/null >/dev/null 2>&1 &
