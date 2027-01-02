# ServerGuard 🛡️

أداة مكتوبة بـ **Go** (ملف تنفيذي واحد، بدون أي مكتبات خارجية، بدون WebView) بتفحص السيرفرات وبتقارنها بمعايير التحصين اللي بتعتمدها الشركات الكبيرة:
**CIS Benchmarks · Microsoft Security Baseline · DISA STIG · NIST 800-53 · PCI-DSS**.

| النسخة | الأنظمة المدعومة | عدد الفحوصات |
|---|---|---|
| **Linux** | Ubuntu, Debian, RHEL, Rocky, Alma, CentOS, Oracle, Amazon Linux, Fedora, SUSE, Alpine, Arch | 130 فحص في 16 مجال |
| **Windows Server** | 2012, 2012 R2, 2016, 2019, 2022, 2025 (Desktop Experience و Server Core، Member و Domain Controller) | 102 فحص في 13 مجال |

بتطلع للفني:
- شو الإجراءات الأمنية **المطبّقة** وشو **الناقص** أو **الضعيف**.
- **خطة عمل مرتبة حسب الأولوية** (Critical ← Low) مع سبب كل بند وأمر الإصلاح الجاهز (وعلى ويندوز: مسار الـ GPO كمان).
- **نتيجة من 100** ودرجة (A–F) وحكم واضح: هل السيرفر "يلبي الحد الأدنى المؤسسي" أو لا.
- تقارير **HTML** (تفتح بأي متصفح بدون إنترنت) و **JSON** (لأنظمة SIEM/CMDB/CI) و **سكربت إصلاح** معلّق بالكامل للمراجعة (bash للينكس، PowerShell للويندوز).

> الأداة **للقراءة فقط**: ما بتعدّل أي إعداد على السيرفر. كل أوامر الإصلاح بتنكتب للفني كاقتراحات.

---

# الجزء الأول: نسخة Windows Server

## التشغيل

افتح **PowerShell أو CMD كمسؤول (Run as administrator)**:

```powershell
.\serverguard-windows-amd64.exe                                   # تقرير على الشاشة
.\serverguard-windows-amd64.exe -html report.html -fix-script fix.ps1
.\serverguard-windows-amd64.exe -no-wu                            # بدون البحث عن التحديثات (أسرع / سيرفر معزول)
```

- إذا شغّلتها **بدبل-كليك**، بتعمل تقرير HTML تلقائياً جنب الملف وبتستنى Enter قبل ما تسكّر النافذة.
- بدون صلاحيات المسؤول كثير فحوصات بتطلع `SKIP` (سياسة كلمات السر، Audit Policy، سجلات الأحداث…).
- الفحص بياخد عادة من 30 ثانية لـ 3 دقائق. أطول خطوة هي البحث في Windows Update / WSUS عن التحديثات الناقصة، وبتقدر تلغيها بـ `-no-wu`.

### ⚠️ ملاحظة مهمة عن Windows Server 2012 / 2012 R2

لغة Go أوقفت دعم 2012/2012 R2 من الإصدار 1.21. الملف الجاهز `serverguard-windows-amd64.exe` مبني بإصدار أحدث، وهو **مدعوم رسمياً على 2016 / 2019 / 2022 / 2025**.

لسيرفرات **2012 و 2012 R2** ابنِ نسخة خاصة بـ Go 1.20 (بتشتغل كمان على كل النسخ الأحدث):
1. نزّل Go 1.20.14 من https://go.dev/dl/ (`go1.20.14.windows-amd64.msi`) على أي جهاز ويندوز.
2. فك الكود المصدري وشغّل: `build-windows-2012.cmd`
3. بيطلع `serverguard-2012.exe`.

(أو على لينكس/ماك: `make windows-legacy GO=/path/to/go1.20.14/bin/go`)

تذكير: 2012 و 2012 R2 **انتهى دعمها نهائياً** (حتى برنامج ESU المدفوع انتهى في 13 أكتوبر 2026)، والأداة رح تعطيها فشل Critical بهالبند.

## شو بيفحص على ويندوز؟ (102 فحص)

| المجال | عدد | أمثلة |
|---|---|---|
| Patch Management & Lifecycle | 5 | تحديثات أمنية ناقصة (WU/WSUS)، آخر تحديث خلال 35 يوم، WSUS/SCCM/التحديث التلقائي، Reboot معلّق، **نسخة ويندوز منتهية الدعم** |
| Windows Firewall | 4 | شغّال على الـ 3 Profiles، Default inbound = Block، Logging، **RDP/SMB/WinRM/SQL مفتوحة لأي عنوان** |
| Accounts & Password Policy | 15 | طول كلمة السر ≥ 14، التعقيد، History، Lockout، Guest، إعادة تسمية Administrator، حسابات بدون كلمة سر، Everyone/Domain Users بمجموعة Administrators |
| User Rights Assignment | 7 | Debug programs، Act as part of OS، RDP logon rights، Deny network logon للحسابات المحلية، الصلاحيات الحساسة |
| Credential Protection & UAC | 14 | NTLMv2 فقط (LM level 5)، WDigest، **LSA Protection (RunAsPPL)**، Credential Guard، **LAPS**، UAC، AutoAdminLogon بكلمة سر مكشوفة، Kerberos AES فقط |
| SMB & Network Protocols | 12 | **SMBv1**، SMB Signing، Null sessions، **LLMNR/NetBIOS/mDNS** (Responder)، Shares مفتوحة لـ Everyone، Hardened UNC paths، SNMP public |
| Remote Access (RDP / WinRM) | 6 | NLA، TLS للـ RDP، مهلات الجلسات، WinRM Basic/Unencrypted، HTTPS listener، CredSSP |
| TLS & Cryptography | 5 | SSL 2/3، TLS 1.0/1.1، RC4/3DES/DES/NULL، .NET Strong Crypto |
| Audit Policy & Event Logs | 12 | Advanced Audit Policy (Logon، Account Mgmt، Process Creation + Command line…)، حجم السجلات، PowerShell Script Block Logging، إرسال السجلات لـ SIEM/WEF، Sysmon |
| Antivirus / EDR | 4 | Real-time AV (Defender أو غيره)، عمر التواقيع، EDR (MDE/CrowdStrike/SentinelOne…)، Tamper protection و ASR والاستثناءات الخطيرة |
| Services & Features | 7 | Print Spooler (PrintNightmare)، Telnet/TFTP، PowerShell v2، Unquoted service paths، خدمات غير لازمة |
| System Hardening | 7 | AlwaysInstallElevated، DEP/SEHOP، AutoRun، Secure Boot، BitLocker، Legal notice وقفل الجلسة، مزامنة الوقت |
| Domain Controller | 4 | LDAP signing، LDAP channel binding، Spooler على الـ DC، **Zerologon** |

اعرض القائمة كاملة: `serverguard-windows-amd64.exe -list`

## شو بتعمل الأداة على السيرفر بالضبط؟ (للقراءة فقط)

- بتقرأ الـ Registry مباشرة (Windows API).
- `secedit /export` و `auditpol /backup` لملفات مؤقتة **بتنحذف فوراً**.
- استعلامات PowerShell للقراءة فقط (`Get-NetFirewallProfile`، `Get-SmbServerConfiguration`، `Get-MpComputerStatus`، WMI…). متوافقة مع PowerShell 3.0+ وبتشتغل بغض النظر عن الـ ExecutionPolicy.
- بحث Windows Update عبر واجهة Windows Update الرسمية. هاد البحث بيتصل بـ WSUS أو Microsoft Update بس ما بنزّل ولا بثبّت إشي، وبتقدر تلغيه بـ `-no-wu`.
- كلمات السر الموجودة بالـ Registry (مثل `DefaultPassword`) و SNMP communities **بتنحجب** ولا بتظهر بأي تقرير.
- كل الفحوصات بتعتمد على **SIDs و GUIDs** مش أسماء، فبتشتغل صح على ويندوز بأي لغة (عربي، فرنسي…).

## التحليل المركزي (Snapshot)

```powershell
# على السيرفر: اجمع البيانات بس
serverguard-windows-amd64.exe -save-snapshot SRV01.json -quiet
# على أي جهاز (ويندوز أو لينكس): حلّل لاحقاً
serverguard-windows-amd64.exe -from-snapshot SRV01.json -html SRV01.html
./serverguard-linux-amd64 -windows-snapshot SRV01.json -html SRV01.html
```
ملف الـ snapshot فيه تفاصيل إعدادات السيرفر، فتعامل معه كملف سرّي.

## ملاحظات للفني (ويندوز)

1. على السيرفرات **المنضمة للدومين** طبّق الإعدادات عبر **Group Policy**، لأن التعديل المحلي ممكن ينمسح عند تحديث الـ GPO. الأداة بتكتب مسار الـ GPO لكل بند.
2. جرّب التعديلات الحساسة على سيرفر واحد أو OU تجريبي أول: NTLM level 5، تعطيل TLS 1.0، RunAsPPL، Deny logon للحسابات المحلية، LDAP signing.
3. خلّي عندك وصول Console/iLO قبل تعديل الجدار الناري أو RDP.
4. بعض بنود `WARN` بتعتمد على دور السيرفر، مثل Print Spooler على سيرفر طباعة أو FTP على سيرفر FTP.

---

# الجزء الثاني: نسخة Linux

## التشغيل

```bash
chmod +x serverguard-linux-amd64
sudo ./serverguard-linux-amd64                       # تقرير ملوّن على الشاشة
sudo ./serverguard-linux-amd64 -html report.html     # + تقرير HTML
sudo ./serverguard-linux-amd64 -fix-script fix.sh    # + سكربت إصلاح (كل الأوامر معلّقة)
```

**لازم يشتغل بـ sudo/root** عشان يقدر يقرأ `/etc/shadow` وقواعد الجدار الناري و `sshd -T`.

## شو بيفحص على لينكس؟ (130 فحص)

| المجال | عدد | أمثلة |
|---|---|---|
| Firewall | 6 | ufw / firewalld / nftables / iptables شغّال، Default deny، IPv6، الاستمرارية بعد إعادة التشغيل، egress |
| SSH Server | 19 | منع دخول root، مفاتيح فقط، MaxAuthTries، Idle timeout، خوارزميات ضعيفة، AllowGroups، صلاحيات المفاتيح |
| Accounts & Authentication | 21 | UID 0، كلمات سر فارغة، pwquality ≥ 14، faillock، sudo logging و NOPASSWD، pam_wheel، MFA |
| File Permissions | 7 | passwd/shadow/sudoers، world-writable، ملفات بدون مالك، SUID خطيرة (GTFOBins) |
| Kernel Hardening | 11 | ASLR، core dumps، kptr/dmesg، ptrace، eBPF، موديولات غير لازمة، USB storage |
| Network Stack & Exposure | 12 | sysctl للشبكة، البورتات المفتوحة، قواعد بيانات/Redis/Docker API مكشوفة |
| Filesystems & Partitions | 8 | /tmp و /dev/shm بـ nodev,nosuid,noexec، أقسام منفصلة، تشفير |
| Patch Management | 5 | تحديثات أمنية معلّقة، التحديث التلقائي، reboot، توقيع الحزم، **EOL** |
| Logging, Auditing & Time | 9 | auditd وقواعده، SIEM، صلاحيات السجلات، مزامنة الوقت |
| Mandatory Access Control | 3 | SELinux / AppArmor |
| Services | 8 | telnet/rsh/tftp، خدمات غير لازمة، MTA مكشوف |
| Intrusion Detection & Integrity | 5 | AIDE/Wazuh، fail2ban/CrowdSec، EDR/AV، rkhunter |
| Boot Security | 4 | كلمة سر GRUB، صلاحيات grub.cfg، rescue mode، Secure Boot |
| Scheduled Jobs | 3 | صلاحيات cron، cron.allow/at.allow، جرد المهام |
| Containers | 5 | Docker API بدون TLS، docker.sock، مجموعة docker، حاويات privileged |
| Crypto, Banners & Misc | 4 | سياسة التشفير، رسائل التحذير، PATH الخاص بـ root، compilers |

## ملاحظات للفني (لينكس)

1. افتح **جلسة SSH ثانية** قبل تعديل SSH أو PAM أو الجدار الناري.
2. قبل `PasswordAuthentication no` تأكد إنه كل الأدمن عندهم مفاتيح، وقبل `AllowGroups` ضيفهم للمجموعة.
3. الأداة بتقترح ملف `00-hardening.conf` لأن sshd بياخد **أول** قيمة بيقرأها، وبتنبّه إذا `50-cloud-init.conf` عم يرجّع `PasswordAuthentication yes`.

---

# مشترك بين النسختين

## فهم النتائج

| الحالة | المعنى |
|---|---|
| `PASS` | الإجراء مطبّق ✔ |
| `FAIL` | الإجراء **ناقص أو غلط**، ولازم يتصلّح |
| `WARN` | مطبّق جزئياً أو بحاجة مراجعة حسب دور السيرفر |
| `SKIP` | مش منطبق على هالسيرفر (مثلاً فحوصات الـ DC على Member Server)، أو بحاجة صلاحيات مسؤول |
| `INFO` | جرد للمراجعة (البورتات، أصحاب الصلاحيات، الـ Roles…) وما بيدخل بالنتيجة |

**النتيجة** = نسبة نجاح موزونة: CRITICAL ×10، HIGH ×5، MEDIUM ×3، LOW ×1، والـ WARN بتنحسب نص علامة.
**الحكم المؤسسي:** السيرفر بينجح فقط إذا **ما في ولا فشل CRITICAL أو HIGH** والنتيجة **≥ 85**.

## الخيارات المشتركة

```
-html FILE / -json FILE / -fix-script FILE      التقارير
-only CATS / -checks IDS / -skip IDS            اختيار الفحوصات
-min-severity high                              تجاهل الأقل خطورة
-fail-under 85 / -fail-on high                  للأتمتة و CI (exit code 1)
-verbose / -quiet / -no-color / -list
-progress                                       سطر على stderr لكل خطوة: SGPROGRESS <خلص> <المجموع> <الجاي>
-stop-with-stdin                                بيوقف لما يتسكّر الإدخال (لما ينقطع اتصال SSH مثلاً)، بكود 130
-ssh-port N                                     (لينكس) المنفذ اللي إنت داخل منه: حلول الجدار الناري بتتركه مفتوح
```

## جوّا «رتّب»

تطبيق «رتّب» بيستعمل الأداة لزر «فحص أمان» بصفحة SSH: `build.rs` تبعه بيبنيها (لينكس amd64 و arm64، وويندوز amd64) وبيحطها جوّاه. وقت الفحص بينسخها للسيرفر على اتصال SSH لمجلد مؤقت، بيشغّلها بـ `-json - -quiet -progress -stop-with-stdin -ssh-port N`، وبيمسحها.

النصوص بالكود إنجليزي، والعربي اللي بيعرضه «رتّب» بملف `lang/ar.po`. كل فحص جديد بده ترجمة هناك، و`go test ./...` بيقول إذا ناقص شي.

## البناء من المصدر

```bash
make test             # الاختبارات (لينكس + ويندوز)
make release          # dist/: linux-amd64, linux-arm64, windows-amd64.exe
make windows-legacy GO=/path/to/go1.20.14/bin/go   # نسخة 2012/2012 R2
```

### هيكل المشروع

```
main.go / main_windows.go   واجهة سطر الأوامر (لينكس / ويندوز)
internal/core/              المحرك المشترك: الأنواع، التقييم، النتيجة
internal/checks/            فحوصات لينكس
internal/wincheck/          فحوصات ويندوز (بتقيّم Snapshot، وبتنفحص على أي نظام)
internal/wincollect/        جمع البيانات على ويندوز (Registry، secedit، auditpol، PowerShell)
internal/report/            التقارير: الشاشة، JSON، HTML، سكربت الإصلاح
remote.go                   لما برنامج ثاني بيشغّلها من بعيد: التقدّم والتوقيف
lang/ar.po                  العربي اللي بيعرضه «رتّب»
```

## المراجع

CIS Benchmarks (Windows Server 2012 R2–2025، Ubuntu، RHEL، Debian، Docker) · Microsoft Security Baseline / Security Compliance Toolkit · DISA STIG · NIST SP 800-53 Rev.5، 800-63B، 800-52r2 · PCI-DSS v4.0 · Microsoft Lifecycle Policy
