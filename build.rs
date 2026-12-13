// Embeds the icon + version info into rattib.exe when a resource compiler is available.
// (The window itself is built by the rattib-ui crate in ui/.)
use std::path::PathBuf;
use std::process::Command;

fn main() {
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
