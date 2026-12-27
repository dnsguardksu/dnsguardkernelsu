# DNSGuard

[English](README.md) | **Türkçe**

Telefondaki bütün DNS sorgularını şifreleyen KernelSU Next modülü.

![Modül panelinin Durum, Sunucular ve Ayarlar sekmeleri, örnek verilerle](docs/panel-tr.png)

> **Uyumluluk:** Yalnızca 64 bit ARM. Başka telefon ve ROM'larda kurulum uyarı verir ama durmaz; modül
> oralarda denenmedi. Otomatik testler, tek bir ROM'un (Infinity X 4.3, Android 17, POCO X7 Pro) çekirdeğini
> ve ağ araçlarını çalıştıran bir sanal makinede yapılır. Gerçek telefonlardan sonuçları Issues bölümüne yazabilirsin.

## Kurulum
1. DNS'i yöneten başka bir modül kullanıyorsan (AdGuardHome gibi) onu kapat.
2. `DNSGuard.zip` dosyasını **Releases** bölümünden indir, KernelSU Next → Modüller → Yükle ile kur.
   Güncellerken eski sürümü kaldırman gerekmez, ayarların korunur.
3. Telefonu yeniden başlat. İnternet birkaç saniye geç gelebilir.
4. Modülün panelini açıp **Testi başlat**'a dokun.

## İnternet gelmezse
- Panel nedenini yazar. En sık karşılaşılan neden, telefonun tarih ya da saatinin yanlış olmasıdır.
- Otel ya da kafe Wi-Fi'ındaysan **Wi-Fi girişi için duraklat**'a dokun ve ağa giriş yap.
- Hemen kapatmak için: panel → Ayarlar → **Korumayı kapat**.
- Panel de açılmıyorsa modülü KernelSU Next'ten kapatıp telefonu yeniden başlat. Modül sistem
  dosyalarına dokunmaz.

## Neler yapar
- **DNS'i şifreler.** Sorgular seçtiğin sunuculara DNS over HTTPS ile gider. Şifresiz DNS telefondan çıkamaz.
- **Kesintide sunucu değiştirir.** En hızlı sunucu kullanılır. Yanıt vermezse aynı sorgu hemen sıradakine
  gönderilir. Düzelince ona geri dönülür.
- **Sızıntı yerine interneti kapatır.** Seçtiğin sunucuların hiçbirine yaklaşık 20 saniye ulaşılamazsa
  internet kapanır, bağlantı düzelince açılır. İstersen yalnızca DNS'in kapanmasını seçebilirsin. Bekleme
  sırasında da şifresiz DNS dışarı çıkamaz; süre, 5G/4G/3G/2G geçişlerinde bağlantı kopmasın diyedir.
- **Mobil şebekeye uyar.** Şebeke türü ya da IP değişince hemen yeniden bağlanır, 2G gibi yavaş hatlarda
  daha uzun bekler.
- **DNSSEC ister.** İmzaları sunucu doğrular. Modül, sunucunun bunu yaptığını düzenli olarak denetler;
  yapmayan sunucuyu kullanmaz.
- **Ev ağını korur.** Bir site adının modem ya da kamera gibi yerel cihazlara yönlendirilmesini engeller
  (DNS rebinding).
- **Hotspot'u da kapsar.** Telefona bağlanan cihazların DNS'i de şifrelenir.

## İsteğe bağlı ayarlar
Hepsi panelin **Ayarlar** sekmesinde açılıp kapanır.
- **Sık girilen siteleri hızlandır** (açık): Daha önce girilen sitenin adresi bekletmeden verilir, yenisi arka
  planda alınır. En çok 12 saatlik adres kullanılır.
- **Yavaş yanıtta yedeğe de sor** (açık): Kullanılan sunucu gecikirse aynı soru yedeğe de gider. Bekleme
  hızlı hatta çeyrek saniye, 2G'de birkaç saniyedir. O sorguyu iki sunucu da görür.
- **Ev cihazlarını adıyla aç** (kapalı): `.lan` ve `.home.arpa` ile biten adlar, bağlı olduğun Wi-Fi'nin
  modemine şifresiz sorulur. Mobil veride hiç sorulmaz. Diğer bütün adlar şifreli gitmeye devam eder.
- **Olayları kaydet** (açık): Kapatınca eski kayıtlar ve günlük dosyaları silinir, yenisi yazılmaz.

## Sunucular
| Sunucu | Grup | Zararlı (42) | Reklam (37) | Yetişkin (10) |
|---|---|---:|---:|---:|
| Cloudflare | Filtresiz | – | – | – |
| Google¹ | Filtresiz | – | – | – |
| Control D | Filtresiz | – | – | – |
| Quad9 | Zararlı siteler | 26 | 0 | 0 |
| Cloudflare Security | Zararlı siteler | 32 | 0 | 0 |
| Control D Malware | Zararlı siteler | 42 | 0 | 0 |
| DNS4EU | Zararlı siteler | 41 | 0 | 0 |
| OpenDNS (Cisco)¹ | Zararlı siteler | – | – | – |
| AdGuard | Reklamlar | – | – | – |
| Control D Ads & Tracking | Reklamlar | 42 | 34 | 0 |
| DNS4EU No Ads | Reklamlar | 41 | 22 | 0 |
| Cloudflare Family | Aile koruması | 32 | 0 | 10 |
| Control D Family | Aile koruması | 42 | 34 | 10 |
| AdGuard Family | Aile koruması | 7 | 30 | 10 |
| DNS4EU Family | Aile koruması | 41 | 22 | 10 |

Sayılar, 26 Aralık 2026'da yapılan denemede engellenen adres sayısıdır.
Küçük bir örnektir ve listeler her gün değişir; sıralamadan çok fikir verir. Hepsi bozuk DNSSEC imzasını
reddetti, geçerli olanı onayladı ve denenen normal sitelerin (banka, e-Devlet, WhatsApp gibi) hiçbirini
engellemedi. Aile koruması grubu Google'da güvenli aramayı da zorunlu kılar.

¹ Sorguları kaydeder. Tire: sayım yok. Filtresiz sunucular zaten hiçbir şeyi engellemez.

Başlangıçta Cloudflare, Quad9 ve AdGuard seçilidir. Panelin **Sunucular** sekmesinden 1 ile 6 arasında
sunucu seçebilirsin. Bir engel yalnızca onu yapan sunucu kullanılırken çalışır; hep çalışsın istiyorsan
yalnızca o gruptan seç.

Listede olmayan bir sunucuyu `/data/adb/dnsguard/config.json` dosyasına ekleyebilirsin:

```json
"custom_servers": [
  {"name": "benim", "host": "dns.example.com", "path": "/dns-query", "addresses": ["203.0.113.5"]}
]
```

Ardından `dnsguard reload` yaz; sunucu panelde görünür.

## Bilmende fayda var
- Aramalar ve acil çağrı konumu, internet kapalıyken de açık kalır.
- Modül, Android'in **Özel DNS** ayarını kapatır. Kaldırınca eski haline döner.
- Bilinen DoH adresleri uygulamalara kapalıdır. Listede olmayan bir DoH sunucusu kullanan uygulama ise
  yakalanamaz, çünkü bağlantısı sıradan bir web bağlantısından ayırt edilemez.
- DNS şifreli olsa da operatörün, bağlandığın IP adreslerini görebilir.
- Girdiğin sitelerin kaydı tutulmaz. Yalnızca olaylar ve engellenen rebinding yanıtları
  `/data/adb/dnsguard/log/` klasörüne yazılır; **Olayları kaydet** kapalıyken onlar da yazılmaz.

## Terminal
Root terminalde `dnsguard` yazınca bütün komutlar listelenir.

## Kaynaktan derleme
`bash build.sh`, dnscrypt-proxy 2.1.22'yi indirir, değişiklikleri uygular ve `DNSGuard.zip` dosyasını üretir. Git, Go 1.27
ve zip yeterlidir. Aynı Go sürümüyle (v1.0.3 için 1.27.5) çıkan dosya, yayımlanan zip ile birebir aynıdır.

| Klasör | İçindekiler |
|---|---|
| `daemon/` | Güvenlik duvarını, kill-switch'i ve paneli yöneten servis (Go) |
| `patches/` | dnscrypt-proxy'deki değişiklikler: yedeğe geçiş, rebinding koruması, hız testi |
| `slim/` | dnscrypt-proxy'nin DNSGuard'da kullanılmayan parçalarının (HTTP/3 gibi) yerini alan küçük dosyalar |
| `module/` | KernelSU betikleri ve panel |
| `tests/` | Sahte DNS sunucuları ve sanal makine testi |

Sanal makine testi için ayrıca telefonun `boot.img` çekirdeği ve ROM'dan çıkarılmış dosyalar gerekir. Bunlar
depoda yoktur.

## Teşekkür ve lisans
DNSGuard, Frank Denis'in [dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy) projesi üzerine kuruludur.
Ayrı bir projedir; dnscrypt-proxy ile ya da listedeki DNS sağlayıcılarıyla bir bağı yoktur.

[ISC lisansı](LICENSE) ile yayımlanır. Zip'in içindeki kütüphanelerin lisansları
[THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt) dosyasındadır.
