# DNSGuard

**English** | [Türkçe](README.tr.md)

A KernelSU Next module that encrypts every DNS query on the phone.

![Status, server and settings tabs of the module panel, with sample data](docs/panel-en.png)

> **Compatibility:** 64-bit ARM only. On other phones and ROMs the installer shows a warning but does not stop;
> the module has not been tested there. Automated tests run in a virtual machine that boots the kernel and
> network tools of one ROM (Infinity X 4.3, Android 17, POCO X7 Pro). Reports from real phones are welcome in Issues.

## Install
1. If you use another module that manages DNS (such as AdGuardHome), disable it.
2. Download `DNSGuard.zip` from **Releases** and install it in KernelSU Next → Modules → Install. When
   updating you do not need to remove the old version, and your settings are kept.
3. Restart the phone. Internet access may take a few extra seconds.
4. Open the module panel and tap **Run test**.

## If there is no internet
- The panel tells you why. The most common reason is a wrong date or time on the phone.
- On hotel or café Wi-Fi, tap **Pause for Wi-Fi sign-in** and sign in to the network.
- To turn it off right away: panel → Settings → **Turn protection off**.
- If the panel does not open either, disable the module in KernelSU Next and restart. The module does not
  touch system files.

## What it does
- **Encrypts DNS.** Queries go to the servers you chose over HTTPS. Unencrypted DNS cannot leave the phone.
- **Switches servers when one fails.** The fastest server is used. If it does not answer, the same query goes
  to the next one at once. It is used again when it recovers.
- **Blocks the internet instead of leaking.** If none of your servers can be reached for about 20 seconds,
  internet access is blocked until one of them responds. You can choose to block only DNS instead. Unencrypted
  DNS cannot get out during the wait either; it is there so that switching between 5G, 4G, 3G and 2G does not
  cut your connections.
- **Adapts to mobile networks.** Reconnects at once when the network type or IP address changes, and waits
  longer on slow links such as 2G.
- **Requires DNSSEC.** The server validates signatures. The module regularly checks that it does and does not
  use a server that fails the check.
- **Protects your home network.** Website names cannot point at local devices such as your router or cameras
  (DNS rebinding).
- **Covers the hotspot.** DNS from devices connected to the phone is encrypted too.

## Optional settings
All of these can be switched in the panel's **Settings** tab.
- **Speed up sites you visit often** (on): the address of a site visited before is returned at once and
  refreshed in the background. Addresses older than 12 hours are not used.
- **Ask a backup when replies are slow** (on): if the server in use is slow, the same question also goes to
  a backup. The wait is a quarter of a second on fast links and a few seconds on 2G. Both servers see that query.
- **Open home devices by name** (off): names ending in `.lan` and `.home.arpa` are looked up unencrypted on the
  router of your current Wi-Fi, never on mobile data. All other names stay encrypted.
- **Keep an event log** (on): turning it off deletes old entries and log files and writes no new ones.

## Servers
| Server | Group | Malicious (42) | Ads (37) | Adult (10) |
|---|---|---:|---:|---:|
| Cloudflare | Unfiltered | – | – | – |
| Google¹ | Unfiltered | – | – | – |
| Control D | Unfiltered | – | – | – |
| Quad9 | Malicious sites | 26 | 0 | 0 |
| Cloudflare Security | Malicious sites | 32 | 0 | 0 |
| Control D Malware | Malicious sites | 42 | 0 | 0 |
| DNS4EU | Malicious sites | 41 | 0 | 0 |
| OpenDNS (Cisco)¹ | Malicious sites | – | – | – |
| AdGuard | Ads | – | – | – |
| Control D Ads & Tracking | Ads | 42 | 34 | 0 |
| DNS4EU No Ads | Ads | 41 | 22 | 0 |
| Cloudflare Family | Family protection | 32 | 0 | 10 |
| Control D Family | Family protection | 42 | 34 | 10 |
| AdGuard Family | Family protection | 7 | 30 | 10 |
| DNS4EU Family | Family protection | 41 | 22 | 10 |

The numbers are how many test addresses each server blocked on 26 December 2026. It is a small sample and the
lists change daily, so treat it as a rough guide. All of them rejected a broken DNSSEC signature, confirmed a
valid one, and blocked none of the ordinary sites tested (such as banks, government services and WhatsApp).
The family group also enforces safe search on Google.

¹ Keeps query logs. A dash means there is no count. Unfiltered servers block nothing by design.

Cloudflare, Quad9 and AdGuard are selected at the start. Choose 1 to 6 servers in the panel's **Servers** tab.
A block only works while a server that does it is in use; if you always want it, select only from that group.

You can add a server that is not listed to `/data/adb/dnsguard/config.json`:

```json
"custom_servers": [
  {"name": "mine", "host": "dns.example.com", "path": "/dns-query", "addresses": ["203.0.113.5"]}
]
```

Then run `dnsguard reload`, and the server appears in the panel.

## Good to know
- Phone calls and emergency-call location keep working while internet access is blocked.
- The module turns off Android's **Private DNS** setting. Removing the module restores it.
- Known DoH addresses are closed to apps. An app that uses a DoH server not on the list cannot be caught,
  because its connection looks like any other web connection.
- Even with encrypted DNS, your carrier can see the IP addresses you connect to.
- The sites you visit are not logged. Only events and blocked rebinding answers are written to
  `/data/adb/dnsguard/log/`, and not even those while **Keep an event log** is off.

## Terminal
Type `dnsguard` in a root terminal to list all commands.

## Building from source
`bash build.sh` downloads dnscrypt-proxy 2.1.22, applies the changes and produces `DNSGuard.zip`. Git, Go 1.27 and
zip are enough. With the same Go version (1.27.5 for v1.0.3) the result is byte-for-byte identical to the release.

| Folder | Contents |
|---|---|
| `daemon/` | The service that manages the firewall, kill switch and panel (Go) |
| `patches/` | Changes to dnscrypt-proxy: failover, rebinding protection, speed test |
| `slim/` | Small stand-ins for parts of dnscrypt-proxy that DNSGuard does not use, such as HTTP/3 |
| `module/` | KernelSU scripts and the panel |
| `tests/` | Mock DNS servers and the virtual machine test |

The virtual machine test also needs the kernel from the phone's `boot.img` and files extracted from the ROM. These
are not included. Code comments are in Turkish.

## Credits and license
DNSGuard is built on [dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy) by Frank Denis. It is a separate
project and is not affiliated with dnscrypt-proxy or the DNS providers listed above.

Released under the [ISC license](LICENSE). Licenses of the libraries inside the zip are in
[THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).
