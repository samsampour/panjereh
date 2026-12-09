## نصب / Install

هر توزیع با systemd (اوبونتو، دبیان، فدورا، آرچ، اوپن‌سوزه، مینت …):

```sh
curl -fsSL https://raw.githubusercontent.com/samsampour/panjereh/main/install.sh | sudo sh
```

یا بسته‌ها / or the packages:

```sh
sudo apt install ./panjereh_{{VERSION}}_amd64.deb        # Ubuntu / Debian / Mint
sudo dnf install ./panjereh-{{VERSION}}-1.x86_64.rpm     # Fedora / RHEL / openSUSE (zypper)
```

بعد از نصب یک بار خارج و دوباره وارد حساب کاربری شو؛ بعد «پنجره» را از منو باز کن.
Log out and back in once, then open "Panjereh" from the app menu.

`SHA256SUMS` lists the digest of every file. Bundled: sing-box, Xray and dnstt-client (see `NOTICE`).
