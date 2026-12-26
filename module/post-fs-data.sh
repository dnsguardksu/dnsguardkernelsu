#!/system/bin/sh
# Ağ daha açılmadan kilitle: açılış sırasında tek bir düz DNS sorgusu bile çıkmasın.
MODDIR=${0%/*}
timeout 10 "$MODDIR/bin/dnsguard" lock >/dev/null 2>&1
