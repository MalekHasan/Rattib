//! The words of a report, in the language of the window. ServerGuard writes English;
//! the Arabic of its texts is in serverguard/lang/ar.po (a test of its own makes sure
//! that no check is missing there). What to watch out for before a fix is from here.

use super::{Finding, Report, Severity, Status};
use crate::i18n::{self, tx};
use std::collections::HashMap;
use std::sync::OnceLock;

fn arabic() -> bool {
    i18n::current().code == "ar"
}

fn catalog() -> &'static HashMap<&'static str, String> {
    static CAT: OnceLock<HashMap<&'static str, String>> = OnceLock::new();
    CAT.get_or_init(|| i18n::parse_po(include_str!("../../../serverguard/lang/ar.po")))
}

/// Arabic runs from right to left, also when its first word is "root" or "SSH". Without this
/// mark in front, such a sentence is laid out the other way, and its words change places.
const RTL: char = '\u{200F}';

/// A fixed text of ServerGuard's: a title, an explanation, an area.
pub fn of(s: &str) -> String {
    match catalog().get(s) {
        Some(t) if arabic() && !t.is_empty() => format!("{RTL}{t}"),
        _ => s.to_string(),
    }
}

/// A sentence with gaps: "{} security update(s), {} update(s) in total".
struct Pattern {
    parts: Vec<&'static str>,
    to: String,
}

fn patterns() -> &'static Vec<Pattern> {
    static P: OnceLock<Vec<Pattern>> = OnceLock::new();
    P.get_or_init(|| {
        let mut v: Vec<Pattern> = catalog()
            .iter()
            .filter(|(k, t)| k.contains("{}") && !t.is_empty())
            .map(|(k, t)| Pattern { parts: k.split("{}").collect(), to: t.clone() })
            .collect();
        // the one that says most about the line first
        v.sort_by_key(|p| std::cmp::Reverse((p.parts.iter().map(|x| x.len()).sum::<usize>(), p.parts.clone())));
        v
    })
}

/// What is in the gaps of `s`, if it is this sentence.
fn gaps<'a>(parts: &[&str], s: &'a str) -> Option<Vec<&'a str>> {
    let (first, rest) = parts.split_first()?;
    let (last, middle) = rest.split_last()?;
    let mut left = s.strip_prefix(first)?;
    let mut out = Vec::new();
    for m in middle {
        let i = left.find(m)?;
        out.push(&left[..i]);
        left = &left[i + m.len()..];
    }
    out.push(left.strip_suffix(last)?);
    Some(out)
}

/// One line of what a check found. Most of them are facts, to be read as they are
/// ("permitrootlogin yes"); what is a sentence is translated, and keeps its names and numbers.
pub fn line(s: &str) -> String {
    if !arabic() {
        return s.to_string();
    }
    if let Some(t) = catalog().get(s).filter(|t| !t.is_empty()) {
        return format!("{RTL}{t}");
    }
    for p in patterns() {
        if let Some(g) = gaps(&p.parts, s) {
            let mut g = g.into_iter();
            let mut out = String::from(RTL);
            for (i, part) in p.to.split("{}").enumerate() {
                if i > 0 {
                    out.push_str(&format!("\u{2068}{}\u{2069}", g.next().unwrap_or("")));
                }
                out.push_str(part);
            }
            return out;
        }
    }
    format!("\u{2066}{s}\u{2069}")
}

#[cfg(test)]
pub fn translated(s: &str) -> bool {
    catalog().get(s).is_some_and(|t| !t.is_empty()) || patterns().iter().any(|p| gaps(&p.parts, s).is_some())
}

pub fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => tx("حرج"),
        Severity::High => tx("عالي"),
        Severity::Medium => tx("متوسط"),
        Severity::Low => tx("منخفض"),
        Severity::Info => tx("للعلم"),
    }
}

pub fn status(s: Status) -> &'static str {
    match s {
        Status::Pass => tx("مطبّق"),
        Status::Fail => tx("مش مطبّق"),
        Status::Warn => tx("بده مراجعة"),
        Status::Skip => tx("ما انفحص"),
        Status::Info => tx("للعلم"),
        Status::Error => tx("الفحص نفسه خرب"),
    }
}

/// "1 critical, 12 high": what keeps the server under the line. ("" = nothing does)
fn urgent(r: &Report) -> String {
    let (c, h) = (r.missing(Severity::Critical), r.missing(Severity::High));
    match (c, h) {
        (0, 0) => String::new(),
        (c, 0) => tr!("{} حرج", c),
        (0, h) => tr!("{} عالي", h),
        (c, h) => tr!("{} حرج و{} عالي", c, h),
    }
}

/// The verdict, in one sentence.
pub fn verdict(r: &Report) -> String {
    let u = urgent(r);
    if r.summary.met {
        tx("بيحقق الحد الأدنى اللي بتطلبه الشركات: ما في شي حرج أو عالي ناقص.").into()
    } else if !u.is_empty() {
        tr!("تحت الحد الأدنى اللي بتطلبه الشركات. ناقص عليه: {}.", u)
    } else {
        tx("ما في شي حرج ولا عالي ناقص، بس العلامة لسا تحت 85.").into()
    }
}

// ------------------------------------------------------------------ advice

/// Who is signed in, and how: what a careless fix would shut out.
#[derive(Clone, Debug, Default)]
pub struct Me {
    /// what this person calls the server
    pub host: String,
    pub user: String,
    pub port: u16,
}

/// Names and numbers keep their own direction inside a sentence.
fn ltr(s: impl std::fmt::Display) -> String {
    format!("\u{2066}{s}\u{2069}")
}

/// A list in a sentence: a line may end between two things, but not inside one.
fn list(v: &[String]) -> String {
    v.iter().map(|x| ltr(x.replace(' ', "\u{a0}"))).collect::<Vec<_>>().join(if i18n::rtl() { "، " } else { ", " })
}

/// What listens on the network there besides SSH ("80 (nginx)"): a firewall that is switched
/// on without them takes the website down.
fn services(r: &Report, ssh: u16) -> Vec<String> {
    let id = if r.windows() { "NET-11" } else { "NET-10" };
    let mut out: Vec<String> = Vec::new();
    for l in r.findings.iter().filter(|f| f.id == id).flat_map(|f| &f.details) {
        let Some(l) = l.trim().strip_prefix("tcp") else { continue };
        let l = l.trim();
        // "0.0.0.0:80 (nginx)" on Linux, "80  nginx" on Windows
        let (at, who) = l.split_once(' ').unwrap_or((l, ""));
        let Some(port) = at.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) else { continue };
        let who = who.trim().trim_matches(['(', ')']);
        if port == ssh || who.starts_with("sshd") {
            continue;
        }
        let what = if who.is_empty() || who == "?" { port.to_string() } else { format!("{port} ({who})") };
        if !out.contains(&what) {
            out.push(what);
        }
    }
    out
}

/// What to do before this fix so that it does not backfire. Most of these have locked
/// somebody out of their own server.
pub fn tip(r: &Report, f: &Finding, me: &Me) -> Option<String> {
    if !matches!(f.status, Status::Fail | Status::Warn) {
        return None;
    }
    let root = me.user == "root";
    let firewall = || {
        let others = services(r, me.port);
        let ssh = tr!("إنت داخل على المنفذ {}: تأكد إنه مسموح قبل ما تشغّل الجدار، وإلا بينقطع السيرفر عنك.", ltr(me.port));
        if others.is_empty() {
            ssh
        } else {
            let more = if others.len() > 8 { "…" } else { "" };
            format!("{ssh} {}", tr!("وهالسيرفر بيستقبل كمان على {}: اسمح للي لازم الناس توصله، وإلا بيوقف.", format!("{}{more}", list(&others[..others.len().min(8)]))))
        }
    };
    if r.windows() {
        return Some(match f.id.as_str() {
            "WFW-01" | "WFW-02" | "WFW-04" => firewall(),
            "UPD-01" | "UPD-02" => tx("خذ نسخة احتياطية أو snapshot قبل التحديث، واحسب حساب إعادة التشغيل بعده.").into(),
            "UPD-04" => tx("اختار وقت هادي: السيرفر بيوقف كم دقيقة وهو عم يعيد التشغيل.").into(),
            "CRD-01" | "CRD-04" | "CRD-13" | "CRY-01" | "CRY-02" | "CRY-04" | "NET-02" | "NET-03" | "DC-01" | "DC-02" => {
                tx("أجهزة وبرامج قديمة ممكن تبطّل تتصل بعد هالتغيير: جرّبه على سيرفر واحد أول.").into()
            }
            "URA-04" | "URA-05" | "URA-06" => tx("تأكد إنك بتقدر تدخل بحساب ثاني قبل ما تمنع الحسابات المحلية، وإلا بتنقفل برّا.").into(),
            _ => return None,
        });
    }
    Some(match f.id.as_str() {
        "FW-01" | "FW-02" | "FW-03" => firewall(),
        "FW-06" => tx("لا تسكّر الاتصالات الطالعة قبل ما تعرف شو بيحتاج السيرفر: التحديثات وأسماء المواقع (DNS) والوقت بيوقفوا بدونها.").into(),
        "SSH-01" if root => tx("إنت داخل هلق باسم root. اعمل مستخدم باسمك معه sudo، وجرّب تدخل فيه من جلسة ثانية، وبعدها سكّر دخول root.").into(),
        "SSH-01" => tr!("تأكد إنه المستخدم {} بيقدر يستعمل sudo قبل ما تسكّر دخول root.", ltr(&me.user)),
        "SSH-02" | "SSH-03" => tx("جرّب أول تدخل بمفتاح من جلسة ثانية. ما عندك مفتاح؟ من «المفاتيح» بصفحة SSH هون بتعمل واحد وبتنسخ نصّه العام للسيرفر.").into(),
        "SSH-07" => tx("هاد بيوقّف الأنفاق (Port forwarding) على هالسيرفر، من «رتّب» ومن غيره. اتركه إذا بتستعملها.").into(),
        "SSH-10" => tx("برامج SSH قديمة ممكن تبطّل تتصل بعد هالتغيير: جرّب من جلسة ثانية قبل ما تسكّر هاي.").into(),
        "SSH-11" => tr!("ضيف المستخدم {} للمجموعة أول، وإلا ما بترجع تقدر تدخل السيرفر.", ltr(&me.user)),
        "ACC-04" => tx("اللي كلمة سره أقدم من سنة رح ينطلب منه يغيّرها بأول دخول، وهاد بيوقّف الحسابات اللي بتستعملها برامج.").into(),
        "ACC-07" | "ACC-08" | "ACC-09" | "ACC-15" => tx("خلّي جلسة root مفتوحة وإنت بتعدّل ملفات PAM: غلطة وحدة فيها بتمنع الكل من الدخول.").into(),
        "ACC-14" => tx("مستخدمين الكلاود (متل ubuntu و ec2-user) ما إلهم كلمة سر. حط لمستخدمك وحدة بالأمر passwd قبل ما تشيل NOPASSWD، وإلا بتخسر sudo.").into(),
        "ACC-17" => tx("إذا في موقع بينعرض من مجلد مستخدم، خادم الويب بيبطّل يقدر يقراه بعد هالتغيير.").into(),
        "FS-02" | "FS-03" | "FS-04" => tx("في برامج تثبيت بتشتغل من هالمجلد: إذا وقف شي بعد noexec، رجّعه مؤقتاً لحد ما يخلص التثبيت.").into(),
        "NET-09" => tx("سيرفرات الكلاود كثير منها بتاخد عنوان IPv6 من هون: تأكد إنه عنوانك ثابت قبل ما تسكّرها.").into(),
        "UPD-01" => tx("خذ نسخة احتياطية أو snapshot قبل التحديث، واحسب حساب إعادة التشغيل بعده.").into(),
        "UPD-03" => tx("اختار وقت هادي: السيرفر بيوقف كم دقيقة وهو عم يعيد التشغيل.").into(),
        "UPD-05" => tx("ترقية النظام خطوة كبيرة: خذ snapshot كامل، وجرّبها على نسخة من السيرفر أول.").into(),
        "LOG-04" => tx("انتبه لكلمة single بهالإعداد: إذا امتلأ القرص، السيرفر بينزل لوضع الصيانة وبتوقف خدماته.").into(),
        "MAC-01" | "MAC-02" => tx("أول إقلاع بعد تفعيل SELinux بيطوّل. ابدأ بوضع permissive وراقب السجلات كم يوم قبل enforcing.").into(),
        "BOOT-01" => tx("احفظ كلمة سر GRUB بمكان آمن: بدونها ما بتقدر تدخل وضع الطوارئ.").into(),
        "CRON-02" => tx("بعدها بس اللي أسماءهم بالملف بيقدروا يشغّلوا مهام: ضيف اللي عندهم مهام أول.").into(),
        "CTR-05" => tx("تغيير إعدادات Docker بيعيد تشغيله، والحاويات بتوقف معه لحظات.").into(),
        "SRV-02" => tx("لا توقّف خدمة إلا وإنت متأكد إنه السيرفر مش محتاجها.").into(),
        _ => return None,
    })
}

/// Before the first fix: the same for every server.
pub fn advice(r: &Report) -> Vec<&'static str> {
    if r.windows() {
        vec![
            tx("ابدأ من فوق: البنود مرتبة من الأخطر للأقل."),
            tx("إذا السيرفر منضم لدومين، طبّق التغيير من Group Policy: التعديل المحلي ممكن ينمسح مع أول تحديث للسياسات."),
            tx("جرّب على سيرفر واحد أول، وخلّي عندك طريقة ثانية للدخول (الكونسول أو iLO) قبل ما تعدّل الجدار الناري أو RDP."),
            tx("بعض البنود بتعتمد على دور السيرفر: مثلاً خدمة الطباعة طبيعية على سيرفر طباعة."),
        ]
    } else {
        vec![
            tx("ابدأ من فوق: البنود مرتبة من الأخطر للأقل."),
            tx("خذ نسخة احتياطية أو snapshot قبل ما تبلّش."),
            tx("خلّي جلسة SSH ثانية مفتوحة وإنت بتعدّل إعدادات SSH أو PAM أو الجدار الناري: إذا صار غلط بترجّعه منها."),
            tx("صلّح بند واحد وجرّب، وبعده اللي بعده. ولما تخلّص افحص من جديد لتشوف الفرق."),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentences_with_gaps() {
        let p = ["", " security update(s), ", " update(s) in total"];
        assert_eq!(gaps(&p, "3 security update(s), 12 update(s) in total"), Some(vec!["3", "12"]));
        assert_eq!(gaps(&p, "3 security update(s)"), None);
        assert_eq!(gaps(&["mode: ", ""], "mode: 0755"), Some(vec!["0755"]));
        // the end has to be the end, and what was used for one gap is not used again
        assert_eq!(gaps(&["a ", " b"], "a x b c"), None);
        assert_eq!(gaps(&["ab", "ba"], "aba"), None);
        assert_eq!(gaps(&["whole"], "whole"), None);
    }

    /// Every line that is a sentence is translated; the rest are facts to read as they are.
    #[test]
    fn a_report_in_arabic() {
        let say = |s: &str| catalog().get(s).is_some_and(|t| !t.is_empty());
        for f in &Report::sample().findings {
            assert!(say(&f.title) && say(&f.rationale) && say(&f.category_name), "{}", f.id);
        }
        for s in ["ufw installed but NOT active", "7 security update(s), 23 update(s) in total", "kernel.kptr_restrict = 0 (expected 1 or 2)", "AppArmor is enabled: 34 profiles enforcing, 2 complain", "no default-deny firewall protects these ports"] {
            assert!(translated(s), "{s}");
        }
        assert!(!translated("permitrootlogin yes (/etc/ssh/sshd_config)"));
        // right to left from the first letter on, whatever language that is in
        for s in [of("SSH does not allow empty passwords"), line("Docker daemon is not running"), line("ufw installed but NOT active")] {
            assert!(s.starts_with(RTL) && s.chars().any(|c| ('\u{600}'..'\u{700}').contains(&c)), "{s}");
        }
        assert!(line("permitrootlogin yes").starts_with('\u{2066}'));
    }

    fn report(details: &[&str]) -> Report {
        let f = Finding { id: "NET-10".into(), status: Status::Info, details: details.iter().map(|s| s.to_string()).collect(), ..Default::default() };
        Report { findings: vec![f], ..Default::default() }
    }

    #[test]
    fn a_firewall_tip_knows_what_else_runs_there() {
        let r = report(&["tcp  0.0.0.0:2222 (sshd)", "tcp  0.0.0.0:80 (nginx)", "tcp  [::]:80 (nginx)", "tcp  10.0.0.5:5432 (postgres)", "udp  0.0.0.0:68 (dhclient)", "tcp  0.0.0.0:9000 (?)", "note: run as root to see the owning process of every socket"]);
        assert_eq!(services(&r, 2222), ["80 (nginx)", "5432 (postgres)", "9000"]);
        let f = Finding { id: "FW-01".into(), status: Status::Fail, ..Default::default() };
        let t = tip(&r, &f, &Me { user: "root".into(), port: 2222, ..Default::default() }).unwrap();
        assert!(t.contains("2222") && t.contains(&list(&services(&r, 2222))), "{t}");
        assert_eq!(list(&["80 (nginx)".into(), "9000".into()]), "\u{2066}80\u{a0}(nginx)\u{2069}، \u{2066}9000\u{2069}");
        // what is in place needs no warning
        assert_eq!(tip(&r, &Finding { status: Status::Pass, ..f }, &Me::default()), None);

        let mut w = report(&["tcp    443  w3wp", "tcp   3389  svchost"]);
        w.host.platform = "windows".into();
        w.findings[0].id = "NET-11".into();
        assert_eq!(services(&w, 22), ["443 (w3wp)", "3389 (svchost)"]);
    }
}
