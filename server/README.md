# rattib-server

سيرفر خاص لـ«رتّب»: بيعطي كل جهاز رقم قصير من 9 أرقام، وبيمرّق الاتصال لما الجهازين ما بيقدروا يتصلوا ببعض مباشرة. هو بيشوف حركة مشفّرة بس، ما بيقدر يشوف الشاشة ولا كلمات السر.

Your own server for Rattib remote control: every computer gets a short 9-digit number, and traffic is relayed when two computers can't reach each other directly. It only ever sees end-to-end encrypted data.

## تشغيل سريع / Quick start

```bash
chmod +x rattib-server-linux
./rattib-server-linux --public 203.0.113.7        # your server's public IP
```

- افتح بالجدار الناري / open in the firewall: **UDP 21116**, **TCP 21117**.
- بيطبع **رمز السيرفر** (`rattib://…`) وبيحفظه بـ `rattib-data/server-code.txt`. الصقه بـ«رتّب» ← التحكم عن بعد ← إعدادات الوصول ← سيرفرك الخاص، على كل جهاز.
- It prints the **server code** (`rattib://…`, also saved in `rattib-data/server-code.txt`). Paste it in Rattib → Remote control → Access settings → Your own server on every computer.

## HTTPS (Let's Encrypt)

```bash
./rattib-server-linux --domain relay.example.com --email you@example.com
```

بيحتاج دومين بيأشّر على السيرفر، و **TCP 443** و **UDP 7842**. / Needs a domain pointing at the server, plus TCP 443 and UDP 7842.

## خيارات / Options

| | |
|---|---|
| `--public <host>` | العنوان اللي بتستخدمه الأجهزة / address computers use to reach the server |
| `--domain <host>` `--email <addr>` | HTTPS بشهادة مجانية / HTTPS with a free certificate |
| `--dir-port <port>` | منفذ الدليل (UDP) / directory port, default 21116 |
| `--relay-port <port>` | منفذ الوسيط (TCP) / relay port, default 21117 |
| `--data <folder>` | المفاتيح والأرقام / keys and numbers, default `./rattib-data` |
| `--new-token` | توكن جديد: الرموز القديمة بتبطّل / new token: old server codes stop working |

نفس الخيارات كمتغيرات بيئة / also as environment variables: `RATTIB_PUBLIC`, `RATTIB_DOMAIN`, `RATTIB_EMAIL`, `RATTIB_DATA`.

## تشغيل دائم / Run it permanently

- **systemd:** `rattib-server.service` (instructions inside).
- **Docker:** `Dockerfile` (instructions inside).
- **Windows:** `rattib-server.exe --public <IP>` (forward the ports on your router).

## ملاحظات / Notes

- **مزامنة SSH (1.1):** السيرفر بيحفظ نسخة مشفّرة من سيرفرات SSH تبع كل مستخدم بمجلد `rattib-data/vaults`. ما معه المفتاح، فبيشوف بيانات مشفّرة بس (حد أقصى 4 ميغا لكل حساب). السيرفرات الأقدم من 1.1 ما بتدعم المزامنة. / **SSH sync (1.1):** the server keeps an encrypted copy of each user's SSH hosts in `rattib-data/vaults`. It never has the key, so it only stores ciphertext (up to 4 MB per account). Servers older than 1.1 don't support sync.
- رقم كل جهاز محسوب من مفتاحه، فبيضل نفسه حتى لو ضاعت بيانات السيرفر. / A computer's number comes from its key, so it stays the same even if the server's data is lost.
- مين معه الرمز بيقدر يستخدم السيرفر ويدوّر على الأرقام، بس ما بيقدر يدخل على أي جهاز بدون كلمة سره. / Anyone with the code can use the relay and look up numbers, but can't get into a computer without its password.
- Build from source: `cargo build -p rattib-server --release` (in the Rattib source folder).
