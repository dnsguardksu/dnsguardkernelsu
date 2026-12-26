#!/system/bin/sh
# Denetleyici de ölebilir: her çıkışta önce ağı kilitle, sonra yeniden başlat.
MODDIR=${0%/*}
BIN="$MODDIR/bin/dnsguard"
LOG=/data/adb/dnsguard/log/service.err
while [ -x "$BIN" ] && [ ! -f "$MODDIR/remove" ]; do
  "$BIN" run >"$LOG" 2>&1
  [ $? -eq 3 ] && break
  "$BIN" lock >/dev/null 2>&1
  sleep 2
done
