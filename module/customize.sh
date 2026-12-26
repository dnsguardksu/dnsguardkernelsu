#!/system/bin/sh
# KernelSU / KernelSU Next kurulum betiği
DATA=/data/adb/dnsguard

[ "$ARCH" = "arm64" ] || abort "! arm64 only / yalnızca arm64 (bu cihaz: $ARCH)"

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
for s in post-fs-data.sh service.sh watchdog.sh action.sh uninstall.sh; do set_perm "$MODPATH/$s" 0 0 0755; done
mkdir -p "$DATA/run" "$DATA/log"
chmod 0700 "$DATA" "$DATA/run" "$DATA/log"

UI_LANG="$("$MODPATH/bin/dnsguard" lang 2>/dev/null)" || abort "! dnsguard bu cihazda çalışmıyor / does not run on this device"
say() { if [ "$UI_LANG" = tr ]; then ui_print "$1"; else ui_print "$2"; fi; }

say "- DNSGuard kuruluyor" "- Installing DNSGuard"
[ "$KSU" = "true" ] || say "! KernelSU bulunamadı. Bu modül KernelSU Next için yazıldı." "! KernelSU not found. This module was written for KernelSU Next."

DEV="$(getprop ro.product.device) $(getprop ro.product.vendor.device) $(getprop ro.product.system.name)"
case "$DEV" in
  *rodin*) say "- POCO X7 Pro (rodin), Android $(getprop ro.build.version.release)" "- POCO X7 Pro (rodin), Android $(getprop ro.build.version.release)" ;;
  *) say "! Bu modül POCO X7 Pro (rodin) için hazırlandı. Senin cihazın: $DEV" "! This module was made for the POCO X7 Pro (rodin). Your device: $DEV" ;;
esac

# Aynı işi yapan iki modül birbirinin kurallarını bozar.
for d in /data/adb/modules/*; do
  if [ ! -f "$d/module.prop" ] || [ -f "$d/disable" ] || [ -f "$d/remove" ]; then continue; fi
  m="$(basename "$d")"
  [ "$m" = "dnsguard" ] && continue
  if grep -qiE 'dnscrypt|adguard ?home|adguardhome|smartdns|mosdns|unbound|dns.?over' "$d/module.prop"; then
    say "! '$m' modülü de DNS'i yönetiyor gibi görünüyor." "! The '$m' module also seems to manage DNS."
    say "!   İkisi birlikte çalışmaz. Yeniden başlatmadan önce onu kapat." "!   They do not work together. Disable it before you restart."
  fi
done

"$MODPATH/bin/dnscrypt-proxy" -version >/dev/null 2>&1 || abort "! dnscrypt-proxy bu cihazda çalışmıyor / does not run on this device"
CONF="$("$MODPATH/bin/dnsguard" check 2>/dev/null)" || abort "! Ayarlar hazırlanamadı / could not prepare the settings"
"$MODPATH/bin/dnscrypt-proxy" -config "$CONF" -check >/dev/null 2>&1 || abort "! dnscrypt-proxy ayarları kabul etmedi / rejected the settings"

ui_print " "
say "  Kurulum tamam, şimdi telefonu yeniden başlat." "  All set. Now restart your phone."
say "  Açılışta internet birkaç saniye geç gelebilir; DNS" "  Internet access may take a few seconds after boot,"
say "  sunucusuna güvenli bağlantı kurulana kadar kapalı kalır." "  until a secure connection to a DNS server is made."
say "  Dil, sunucular ve diğer ayarlar modülün panelinde." "  Language, servers and settings are in the module panel."
ui_print " "
