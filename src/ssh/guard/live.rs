//! The whole check against real servers: tools/guard_check.sh makes one and runs these.
//! Each of them takes the server from the environment:
//!   RATTIB_GUARD_SSH   user@host:port
//!   RATTIB_GUARD_KEY   file with the private key that gets in
//!   RATTIB_GUARD_PASSWORD  this user's: for sudo, and to sign in where the key does not do
//!   RATTIB_GUARD_ROOT  "1" if the check should end up with root's rights, "0" if not
//!   RATTIB_GUARD_DEEP  "1" for the slow part too (all files; on Windows its updates)
//! They print what the check found. A line with a "*" is shown in English in an Arabic report
//! too: most are facts, to be read as they are, but a sentence is missing in serverguard/lang/ar.po.

use super::super::conn::{self, Ev, Ui};
use super::super::vault::{self, Host, Key};
use super::*;
use std::sync::Mutex;

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

fn host() -> Host {
    static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let key = KEY.get_or_init(|| {
        // (servers trusted here are none of this computer's business: that stays beside the key,
        // in the folder that whoever runs this throws away)
        let file = std::path::PathBuf::from(env("RATTIB_GUARD_KEY"));
        let pem = std::fs::read_to_string(&file).expect("RATTIB_GUARD_KEY");
        let dir = file.with_file_name("data");
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("RATTIB_DATA", &dir);
        vault::get().put_key(Key { label: "test".into(), secret: vault::seal(&pem), ..Default::default() })
    });
    let at = env("RATTIB_GUARD_SSH");
    let (user, addr) = at.split_once('@').expect("RATTIB_GUARD_SSH=user@host:port");
    let (addr, port) = addr.rsplit_once(':').unwrap();
    Host { addr: addr.into(), port: port.parse().unwrap(), user: user.into(), key: key.clone(), ..Default::default() }
}

async fn connect() -> Conn {
    let ui: Ui = Arc::new(|ev| match ev {
        Ev::HostKey { reply, .. } => drop(reply.send(true)),
        Ev::Secret { prompt, reply, .. } => match env("RATTIB_GUARD_PASSWORD") {
            p if p.is_empty() => panic!("asked for: {prompt}"),
            p => drop(reply.send(Some((p, false)))),
        },
        Ev::Changed(_) => {}
    });
    Arc::new(conn::connect(&host(), &ui, &|_| {}).await.expect("connect").0)
}

async fn rights(c: &Conn, s: &Server) -> As {
    if s.root || s.windows || !s.sudo {
        return As::Me;
    }
    let pass = env("RATTIB_GUARD_PASSWORD");
    match sudo(c, None).await.unwrap() {
        Sudo::Yes => As::Sudo,
        Sudo::Password if !pass.is_empty() => {
            assert_eq!(sudo(c, Some("not the password")).await.unwrap(), Sudo::Password);
            // (only who gives the right one is told that sudo is not for them)
            match sudo(c, Some(&pass)).await.unwrap() {
                Sudo::Yes => As::Password(pass),
                Sudo::No(why) => {
                    eprintln!("{why}");
                    As::Me
                }
                Sudo::Password => panic!("the password was not accepted"),
            }
        }
        _ => As::Me,
    }
}

/// What a check could leave behind: its folder, or itself still running.
async fn left_behind(c: &Conn, s: &Server) -> String {
    let r = if s.windows {
        quick(c, &powershell("Get-ChildItem ([IO.Path]::GetTempPath()),($env:SystemRoot+'\\Temp') -ErrorAction SilentlyContinue | Where-Object Name -Match '^(rattib-check|serverguard)-' | ForEach-Object { $_.FullName }; Get-Process serverguard -ErrorAction SilentlyContinue | ForEach-Object { 'running: '+$_.Id }"), b"").await
    } else {
        quick(c, "sh -s", b"ls -d /var/tmp/.rattib-check.* /tmp/.rattib-check.* /dev/shm/.rattib-check.* \"$HOME\"/.rattib-check.* 2>/dev/null; for p in /proc/[0-9]*; do case \"$(tr '\\0' ' ' <$p/cmdline 2>/dev/null)\" in *rattib-check.*serverguard*) echo \"running: $p\";; esac; done").await
    };
    String::from_utf8_lossy(&r.unwrap().out).trim().to_string()
}

async fn wait_clean(c: &Conn, s: &Server) {
    let t = Instant::now();
    loop {
        let left = left_behind(c, s).await;
        if left.is_empty() {
            return;
        }
        assert!(t.elapsed() < Duration::from_secs(8), "left on the server:\n{left}");
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

#[test]
#[ignore = "needs a server: tools/guard_check.sh"]
fn guard_live_report() {
    conn::rt().block_on(async {
        let c = connect().await;
        let s = look(&c).await.unwrap();
        eprintln!("{s:?}");
        // (its own port: behind a router we know it by another one)
        assert_ne!(s.port, 0);
        let who = rights(&c, &s).await;
        let steps = Mutex::new(Vec::new());
        let t = Instant::now();
        let r = run(&c, &s, &How { who, deep: env("RATTIB_GUARD_DEEP") == "1" }, &|p| steps.lock().unwrap().push(p), &NEVER).await.unwrap();
        eprintln!("{} checks in {:.1?}: score {} ({}), as root: {}", r.findings.len(), t.elapsed(), r.summary.score, r.summary.grade, r.host.run_as_root);
        assert!(r.findings.len() >= if s.windows { 100 } else { 130 });
        assert_eq!(r.windows(), s.windows);
        assert_eq!(r.host.run_as_root, env("RATTIB_GUARD_ROOT") == "1");
        assert!(r.findings.iter().all(|f| f.status != Status::Error), "{:?}", r.findings.iter().find(|f| f.status == Status::Error));
        // who switches the firewall on the way it says is still connected afterwards
        let fix = r.findings.iter().find(|f| f.id == "FW-01" && f.status == Status::Fail).map(|f| f.remediation.clone());
        assert!(fix.as_ref().is_none_or(|f| f.contains(&format!("{}/tcp", s.port))), "{fix:?}");
        // the way there: all of it copied, then every check in turn
        let steps = steps.into_inner().unwrap();
        assert!(steps.contains(&Step::Copying(1.0)));
        let done: Vec<(u32, u32)> = steps.iter().filter_map(|s| if let Step::Checking(d, t, _) = s { Some((*d, *t)) } else { None }).collect();
        assert!(done.len() > 10 && done.windows(2).all(|w| w[0].0 <= w[1].0 && w[0].1 >= w[1].1), "{done:?}");
        assert_eq!(done.last().map(|(d, t)| d == t), Some(true));
        assert_eq!(left_behind(&c, &s).await, "");
        for f in &r.findings {
            eprintln!("  {} {:?}", f.id, f.status);
            f.details.iter().for_each(|d| eprintln!("    {} {d}", if text::translated(d) { ' ' } else { '*' }));
        }
        if let Ok(dir) = std::env::var("RATTIB_GUARD_OUT") {
            let me = text::Me { host: "web01".into(), user: host().user, port: host().port };
            for lang in ["ar", "en"] {
                crate::i18n::set(lang);
                std::fs::write(format!("{dir}/report-{lang}.html"), export::html(&r, &me)).unwrap();
            }
            std::fs::write(format!("{dir}/fix{}", if s.windows { ".ps1" } else { ".sh" }), export::script(&r)).unwrap();
        }
    });
}

#[test]
#[ignore = "needs a server: tools/guard_check.sh"]
fn guard_live_stop() {
    conn::rt().block_on(async {
        let c = connect().await;
        let s = look(&c).await.unwrap();
        let how = How { who: rights(&c, &s).await, deep: true };
        // stopped in the middle of the checks
        let cancel = AtomicBool::new(false);
        let at = |p| {
            if matches!(p, Step::Checking(d, ..) if d >= 2) {
                cancel.store(true, Relaxed);
            }
        };
        let t = Instant::now();
        let e = run(&c, &s, &how, &at, &cancel).await.unwrap_err();
        assert_eq!(e, "cancelled", "after {:?}", t.elapsed());
        wait_clean(&c, &s).await;
        // and while it was still on its way there
        let cancel = AtomicBool::new(false);
        let at = |p| {
            if matches!(p, Step::Copying(x) if x > 0.0) {
                cancel.store(true, Relaxed);
            }
        };
        assert_eq!(run(&c, &s, &how, &at, &cancel).await.unwrap_err(), "cancelled");
        wait_clean(&c, &s).await;
    });
}

#[test]
#[ignore = "needs a server: tools/guard_check.sh"]
fn guard_live_connection_lost() {
    conn::rt().block_on(async {
        let c = connect().await;
        let s = look(&c).await.unwrap();
        let how = How { who: rights(&c, &s).await, deep: true };
        let (c2, s2) = (c.clone(), s.clone());
        let begun = Arc::new(AtomicBool::new(false));
        let b = begun.clone();
        let check = tokio::spawn(async move {
            run(&c2, &s2, &how, &|p| if matches!(p, Step::Checking(d, ..) if d >= 2) { b.store(true, Relaxed) }, &NEVER).await
        });
        while !begun.load(Relaxed) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        c.disconnect(russh::Disconnect::ByApplication, "", "en").await.unwrap();
        assert!(check.await.unwrap().is_err());
        let c = connect().await;
        wait_clean(&c, &s).await;
    });
}
