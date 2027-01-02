// Embeds the icon + version info into rattib.exe when a resource compiler is available,
// and ServerGuard, the program that checks a server's security, into every Rattib.
// (The window itself is built by the rattib-ui crate in ui/.)
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The servers ServerGuard can run on (the names Go gives them).
const SERVERS: [(&str, &str); 3] = [("linux", "amd64"), ("linux", "arm64"), ("windows", "amd64")];

/// Builds serverguard/ (written in Go) for each kind of server and packs it: it travels
/// inside Rattib and is copied to the server that is checked. Without Go everything else
/// is built all the same, and the security check says what is missing (the tests do too).
fn serverguard(out: &Path) {
    println!("cargo:rerun-if-changed=serverguard");
    println!("cargo:rerun-if-env-changed=RATTIB_GO");
    let go = std::env::var("RATTIB_GO").unwrap_or_else(|_| "go".into());
    let exe = |os: &str, arch: &str| out.join(format!("serverguard-{os}-{arch}"));
    // (all at once: Go builds its own library first for each of them)
    let builds: Vec<_> = SERVERS
        .iter()
        .map(|(os, arch)| {
            Command::new(&go)
                .current_dir("serverguard")
                .args(["build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w", "-o"])
                .arg(exe(os, arch))
                .arg(".")
                // (whatever this computer's own Go settings are: the servers are other machines)
                .envs([("GOOS", *os), ("GOARCH", *arch), ("GOAMD64", "v1"), ("CGO_ENABLED", "0"), ("GOFLAGS", ""), ("GOWORK", "off"), ("GOTOOLCHAIN", "local")])
                .stdin(Stdio::null())
                .spawn()
        })
        .collect();
    for ((os, arch), build) in SERVERS.iter().zip(builds) {
        let mut packed = Vec::new();
        match build.and_then(|mut b| b.wait()) {
            Ok(done) if done.success() => {
                let program = std::fs::read(exe(os, arch)).expect("ServerGuard was just built");
                let mut gz = flate2::write::GzEncoder::new(&mut packed, flate2::Compression::best());
                gz.write_all(&program).and_then(|_| gz.try_finish()).expect("packing ServerGuard");
            }
            Ok(_) => panic!("ServerGuard (serverguard/) did not build for {os}/{arch}: see above"),
            Err(e) => println!("cargo:warning=Building without the server security check: Go 1.20 or newer is needed for it ({go}: {e}). Install it from https://go.dev/dl, then run: cargo clean -p rattib"),
        }
        std::fs::write(out.join(format!("serverguard-{os}-{arch}.gz")), packed).unwrap();
    }
}

fn main() {
    serverguard(&PathBuf::from(std::env::var("OUT_DIR").unwrap()));
    println!("cargo:rerun-if-changed=res/rattib.rc");
    println!("cargo:rerun-if-changed=res/rattib.ico");
    println!("cargo:rerun-if-changed=res/rattib.manifest");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if env == "gnu" {
        // OpenH264 is C++: link its runtime into the exe instead of needing
        // libstdc++-6.dll (.cargo/config.toml keeps cc from adding the DLL one).
        // Link args come after the libraries, so the archive resolves them.
        println!("cargo:rustc-link-arg-bins=-static");
        println!("cargo:rustc-link-arg-bins=-Wl,-Bstatic,--start-group,-lstdc++,-lgcc,-lgcc_eh,-lmingw32,-lmingwex,-lmsvcrt,-lkernel32,--end-group,-Bdynamic");
        let obj = out.join("rattib_res.o");
        for tool in ["x86_64-w64-mingw32-windres", "windres"] {
            let ok = Command::new(tool)
                .args(["-I", "res", "-i", "res/rattib.rc", "-O", "coff", "-o"])
                .arg(&obj)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                println!("cargo:rustc-link-arg-bins={}", obj.display());
                return;
            }
        }
    } else if env == "msvc" {
        let res = out.join("rattib.res");
        let ok = Command::new("rc.exe")
            .args(["/nologo", "/i", "res", "/fo"])
            .arg(&res)
            .arg("res/rattib.rc")
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            println!("cargo:rustc-link-arg-bins={}", res.display());
            return;
        }
    }
    println!("cargo:warning=No resource compiler found; building without the icon.");
}
