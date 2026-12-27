#!/system/bin/sh
# Denetleyici de ölebilir: her çıkışta önce ağı kilitle, sonra yeniden başlat.
MODDIR=${0%/*}
BIN="$MODDIR/bin/dnsguard"
LOG=/data/adb/dnsguard/log/service.err
CODE=0
while [ -x "$BIN" ] && [ ! -f "$MODDIR/remove" ]; do
  mv -f "$LOG" "$LOG.old" 2>/dev/null # çökme nedeni silinmesin, sıradaki başlangıçta olaylara yazılır
  DNSGUARD_LAST_EXIT=$CODE "$BIN" run >"$LOG" 2>&1
  CODE=$?
  [ $CODE -eq 3 ] && break
  "$BIN" lock >/dev/null 2>&1
  sleep 2
done
