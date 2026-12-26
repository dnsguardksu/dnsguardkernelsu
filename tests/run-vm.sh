#!/bin/bash
# Teslim edilecek zip'in kendisini sınar.
# Kullanım: R=... VM=... KERNEL=... tests/run-vm.sh [mksh|ash] [mobile]   (mobile: yalnızca mobil şebeke koşulları)
set -e
P=$(cd "$(dirname "$0")/.." && pwd)
R=${R:?dnscrypt-proxy 2.1.22 kaynak ağacı (vendor klasörü için)}
VM=${VM:?çalışma klasörü}   # VM/rd: ROM kök dizini (system/bin, apex/com.android.runtime); VM/busybox isteğe bağlı
KERNEL=${KERNEL:?boot.img içinden açılmış çekirdek}
S=${1:-mksh}
cd $R; rm -rf zz_mock zz_vmtest; mkdir zz_mock zz_vmtest
cp $P/tests/mockdoh/*.go zz_mock/; cp $P/tests/vmtest/*.go zz_vmtest/
export CGO_ENABLED=0 GOARCH=arm64
rm -rf $VM/rdt; mkdir -p $VM/rdt; cp -a $VM/rd/. $VM/rdt/; rm -rf $VM/rdt/system/cacerts
GOOS=linux go build -mod=vendor -o $VM/rdt/init ./zz_vmtest; GOOS=linux go build -mod=vendor -o $VM/rdt/mockdoh ./zz_mock
mkdir -p $VM/rdt/data/adb/modules/dnsguard; unzip -q ${ZIP:-$P/DNSGuard.zip} -d $VM/rdt/data/adb/modules/dnsguard; chmod -R 755 $VM/rdt/data/adb/modules/dnsguard
[ -f $VM/busybox ] && cp $VM/busybox $VM/rdt/busybox && chmod 755 $VM/rdt/busybox
rm -rf zz_mock zz_vmtest
(cd $VM/rdt && find . | cpio -o -H newc --quiet | gzip -1 > ../rdt.gz)
timeout ${T:-900} qemu-system-aarch64 -M virt,gic-version=3 -cpu max,pauth-impdef=on -smp 2 -m 3072 -nographic -no-reboot -kernel $KERNEL -initrd $VM/rdt.gz -append "console=ttyAMA0 panic=5 rdinit=/init loglevel=3 epoch=$(date +%s) shell=$S only=${2:-all}" 2>&1 | grep --line-buffered -v "linker: Warning" > ${LOG:-/tmp/vm.log}
