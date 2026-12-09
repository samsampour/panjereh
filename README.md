<div dir="rtl">

# پنجره (Panjereh)

کلاینت VPN برای لینوکس، برای کسانی که روی اندروید و ویندوز با برنامه‌هایی مثل NetMod یا HTTP Injector کار می‌کنند و روی اوبونتو چیزی مثل آن ندارند: اکانت SSH (سرور، نام کاربری، رمز) را بده، اگر لازم بود پیلود یا SNI هم بگذار، و وصل شو. لینک‌های V2Ray و اشتراک‌ها هم کار می‌کنند.

یک برنامهٔ کوچک با خط فرمان کامل و یک صفحهٔ گرافیکی ساده، فارسی و انگلیسی.

[English below](#english)

## امکانات

- **SSH** با رمز یا کلید، در حالت‌های:
  - مستقیم
  - SSL/TLS با SNI دلخواه (stunnel)
  - پیلود HTTP، با `[split]` و همهٔ جایگزین‌های معمول
  - وب‌سوکت
  - پروکسی HTTP به‌همراه پیلود
  - SSL به‌همراه پیلود
  - DNSTT (SlowDNS)
- برای SSH: **UDP از راه UDPGW** (badvpn) برای تماس‌ها و بازی‌ها، چند اتصال موازی، و اتصال دوبارهٔ خودکار.
- **لینک‌ها**: `vless` (با Reality و XHTTP)، `vmess`، `trojan`، `ss`، `hysteria2`/`hy2`، `tuic`، `anytls`، `socks`، `wireguard` و `ssh`.
- **ورود از فایل**: فایل‌های WireGuard (`.conf`)، کانفیگ sing-box، و متن اکانت SSH به همان شکلی که فروشنده‌ها می‌فرستند.
- **اشتراک (ساب)**: به‌روزرسانی خودکار، با نمایش حجم مصرف‌شده و تاریخ انقضا.
- **کل سیستم (TUN)** یا فقط **پروکسی محلی** (SOCKS5/HTTP روی `127.0.0.1:10808`).
- **کیل‌سوییچ**: اگر VPN قطع شود اینترنت هم قطع می‌شود. حتی اگر برنامه کرش کند قطع می‌ماند و خودش دوباره وصل می‌شود.
- **برنامه به برنامه**: فقط برنامه‌های انتخابی از VPN رد شوند، یا برعکس، برنامه‌های انتخابی بیرون از VPN بمانند.
- سایت‌های ایرانی (`.ir`) و دامنه‌ها یا IPهای دلخواه بدون VPN باز شوند.
- پینگ سرورها، تست اتصال، نمایش سرعت و مصرف، گزارش زنده، و کپی لینک برای اشتراک‌گذاری.

## نصب

روی هر توزیعی که systemd دارد (اوبونتو، دبیان، مینت، فدورا، آرچ، اوپن‌سوزه و …):

<div dir="ltr">

```sh
curl -fsSL https://raw.githubusercontent.com/samsampour/panjereh/main/install.sh | sudo sh
```

</div>

یا بستهٔ مناسب را از [Releases](https://github.com/samsampour/panjereh/releases) بگیر:

<div dir="ltr">

```sh
sudo apt install ./panjereh_*_amd64.deb      # اوبونتو، دبیان، مینت
sudo dnf install ./panjereh-*.x86_64.rpm     # فدورا
```

</div>

بعد از نصب یک بار از حساب کاربری خارج شو و دوباره وارد شو تا بدون `sudo` کار کند. بعد «پنجره» را از منوی برنامه‌ها باز کن.

برای حذف: `sudo sh install.sh --uninstall` (یا `sudo apt remove panjereh`).

## استفاده

### گرافیکی

«پنجره» را از منو باز کن یا بنویس `panjereh gui`. در بخش «افزودن» لینک یا متن اکانت را بچسبان، یا فرم SSH را پر کن. بعد سرور را انتخاب کن و دکمهٔ بزرگ را بزن.

### خط فرمان

<div dir="ltr">

```sh
panjereh add-ssh --name Germany --host de.example.com --user ali --pass 1234 --udpgw 7300   # اکانت SSH
panjereh add-ssh --host 1.2.3.4 --port 443 --user ali --pass 1234 --sni zula.ir           # SSL + SNI
panjereh add-ssh --host 1.2.3.4 --port 80 --user ali --pass 1234 --ws                     # وب‌سوکت
panjereh add-ssh --host 1.2.3.4 --user ali --pass 1234 --proxy 10.0.0.1:8080 \
    --payload 'CONNECT [host_port] [protocol][crlf]Host: m.example.com[crlf][crlf]'

# لینک، فایل یا اشتراک
panjereh import 'vless://...' 'ssh://ali:1234@1.2.3.4:443?sni=zula.ir#Iran'
panjereh import ~/Downloads/wg0.conf
panjereh sub add 'https://example.com/sub/abc' --name MySub

panjereh list                 # فهرست با شماره
panjereh ping                 # پینگ همه
panjereh connect 2            # با شماره، نام یا بخشی از نام
panjereh status
panjereh disconnect

panjereh killswitch on
panjereh split bypass && panjereh split add qbittorrent steam     # این‌ها بدون VPN
panjereh split only && panjereh split add telegram-desktop        # فقط این با VPN
panjereh split apps                                               # برنامه‌های نصب‌شده
panjereh set mode proxy       # فقط پروکسی محلی
panjereh set bypass-iran on
panjereh logs -f
```

</div>

همهٔ دستورها: `panjereh help`.

### لینک SSH

<div dir="ltr">

```
ssh://USER:PASS@HOST:PORT?sni=zula.ir&payload=...&proxy=HOST:PORT&udpgw=7300&connections=2#NAME
```

</div>

| پارامتر | معنی |
|---|---|
| `tls=1` یا `sni=…` | اتصال داخل TLS، با SNI دلخواه |
| `payload=…` | پیلود (URL-encoded)؛ یا `payload_b64=…` |
| `ws=1` | پیلود آمادهٔ وب‌سوکت |
| `proxy=host:port` | پروکسی HTTP واسط |
| `udpgw=7300` | پورت UDPGW روی سرور |
| `connections=2` | تعداد اتصال موازی (۱ تا ۸) |
| `dnstt_domain`، `dnstt_pubkey`، `dnstt_resolver` | DNSTT (SlowDNS) |
| `hostkey=SHA256:…` | کلید سرور (اگر نباشد بار اول ذخیره می‌شود) |

### جایگزین‌های پیلود

`[host]`، `[port]`، `[host_port]`، `[protocol]`، `[method]`، `[ua]`، `[crlf]`، `[lf]`، `[cr]`، `[raw]`، `[real_raw]`، `[split]` (مکث ۱۰۰ میلی‌ثانیه)، `[delay_split]` (۱٫۵ ثانیه)، `[instant_split]`. نوشتن `\r\n` هم کار می‌کند.

## چطور کار می‌کند

<div dir="ltr">

```
panjereh (CLI / صفحهٔ گرافیکی)  ──Unix socket──▶  panjereh daemon (systemd, root)
                                                    ├─ موتور SSH داخلی (Go): پیلود، TLS، پروکسی، UDPGW
                                                    ├─ sing-box: TUN، مسیریابی برنامه‌ها، DNS، پروتکل‌های V2Ray
                                                    ├─ Xray: فقط برای XHTTP، mKCP و VLESS encryption
                                                    └─ nftables/iptables: کیل‌سوییچ
```

</div>

- سرویس با دسترسی root اجرا می‌شود. اعضای گروه `panjereh` بدون `sudo` با آن کار می‌کنند.
- صفحهٔ گرافیکی فقط روی `127.0.0.1` است. با یک کد یک‌بارمصرف باز می‌شود که فقط از راه سوکت داده می‌شود، پس سایت‌ها و کاربران دیگر به آن دسترسی ندارند.
- اتصال‌های خود برنامه یک علامت (fwmark) دارند. کیل‌سوییچ هر چیزی را که نه از TUN می‌رود و نه این علامت را دارد می‌بندد.
- پروفایل‌ها و رمزها در `/var/lib/panjereh/state.json` ذخیره می‌شوند و فقط root به آن دسترسی دارد.

## ساخت از سورس

به Go 1.27 نیاز دارد:

<div dir="ltr">

```sh
go build -o panjereh ./cmd/panjereh
scripts/build-release.sh 0.1.0 amd64     # بستهٔ کامل همراه با sing-box، Xray و dnstt-client
```

</div>

برنامه sing-box و Xray را این‌جاها پیدا می‌کند، به همین ترتیب:

1. متغیرهای `PANJEREH_SING_BOX` و `PANJEREH_XRAY`
2. `/usr/lib/panjereh`
3. کنار خود برنامه
4. `PATH`

## تست

<div dir="ltr">

```sh
go test ./...
bash test/e2e/run.sh      # در Docker: سرور SSH، VLESS، Trojan و Xray واقعی
```

</div>

تست کامل این‌ها را بررسی می‌کند:

- اتصال با هر نوع پروفایل در حالت TUN
- رسیدن پیلود و SNI به سرور
- UDP از راه UDPGW
- مسیریابی برنامه‌ها در هر دو حالت
- کیل‌سوییچ: بسته ماندن هنگام کرش و اتصال دوبارهٔ خودکار
- حالت پروکسی
- پیام درست برای رمز اشتباه

## مجوز

[GPL-3.0-or-later](LICENSE). در بسته‌های آماده این برنامه‌ها هم هستند، هر کدام با مجوز خودش (فایل `NOTICE` را ببین):

- [sing-box](https://github.com/SagerNet/sing-box) با مجوز GPL-3.0
- [Xray-core](https://github.com/XTLS/Xray-core) با مجوز MPL-2.0
- [dnstt](https://www.bamsoftware.com/git/dnstt.git) (مالکیت عمومی)

این پروژه هیچ ارتباطی با NetMod یا سازندگانش ندارد.

</div>

---

## English

**Panjereh** ("window" in Persian) is a VPN client for Linux. It works like the NetMod / HTTP Injector apps people use on Android and Windows, which have no Linux version.

Give it an SSH account and connect. Payload, SNI and proxy settings are there if you need them. It also takes V2Ray-family links and subscriptions. It comes as one binary with a full command line and a small graphical interface in Persian and English.

**Features**

- **SSH** with a password or a key. Modes:
  - direct
  - TLS with a custom SNI
  - HTTP payload, with `[split]` and the usual placeholders
  - WebSocket
  - HTTP proxy + payload
  - TLS + payload
  - DNSTT (SlowDNS)
- **UDP over UDPGW**, parallel connections, automatic reconnect.
- **Share links**:
  - VLESS, including Reality and XHTTP
  - VMess
  - Trojan
  - Shadowsocks
  - Hysteria2
  - TUIC
  - AnyTLS
  - SOCKS
  - WireGuard
  - `ssh://`
- **Files and text**: WireGuard `.conf`, sing-box JSON, and SSH account text as sellers send it.
- **Subscriptions**, with usage and expiry.
- **Connection type**: system-wide (TUN) or a local SOCKS5/HTTP proxy on `127.0.0.1:10808`.
- **Kill switch**, which also holds if the daemon crashes. The restarted daemon reconnects by itself.
- **Per-app routing**: only chosen apps use the VPN, or chosen apps skip it.
- **Direct sites**: `.ir` sites and your own domains or IP ranges can skip the VPN.

**Install** (any distribution with systemd):

```sh
curl -fsSL https://raw.githubusercontent.com/samsampour/panjereh/main/install.sh | sudo sh
```

You can also get the `.deb` and `.rpm` packages from [Releases](https://github.com/samsampour/panjereh/releases). After installing, log out and back in once, then open "Panjereh" from the menu or run `panjereh gui`.

**Command line**: see the Persian section above for examples, or run `panjereh help`.

**How it works**:

- A root daemon, managed by systemd, holds the connection. It runs:
  - a built-in Go SSH engine
  - sing-box, for TUN, routing, DNS and the V2Ray protocols
  - Xray, only for XHTTP, mKCP and VLESS encryption
  - nftables or iptables rules for the kill switch
- The CLI and the web UI talk to the daemon over a Unix socket. Members of the `panjereh` group can use it without sudo.
- The UI listens on 127.0.0.1 only, behind a one-time login code.

**Build and test**:

```sh
go test ./...
bash test/e2e/run.sh
scripts/build-release.sh VERSION amd64
```

`test/e2e/run.sh` runs the client against real servers in Docker.

**License**: [GPL-3.0-or-later](LICENSE). Release bundles also contain these programs, each under its own license (see `NOTICE`):

- sing-box (GPL-3.0)
- Xray-core (MPL-2.0)
- dnstt-client (public domain)

This project is not affiliated with NetMod.
