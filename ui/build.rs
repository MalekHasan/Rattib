// Compiles the window: ui/*.slint plus generated left-to-right copies.
use std::path::PathBuf;

#[path = "../build/mirror.rs"]
mod mirror;

/// Copy *.slint to OUT_DIR/ui with generated left-to-right copies appended.
fn mirrored_ui() -> PathBuf {
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("ui");
    std::fs::create_dir_all(&out).unwrap();
    let mut needs = std::collections::HashSet::new();
    for f in ["theme.slint", "app.slint"] {
        println!("cargo:rerun-if-changed={f}");
        let src = std::fs::read_to_string(f).unwrap();
        let full = mirror::extend_imports(&mirror::generate(&src, &mut needs), &needs);
        let to = out.join(f);
        std::fs::write(&to, full).unwrap();
        // As old as the file it is made from: cargo watches this one too, and would build
        // everything again every time if it was newer than the build itself.
        let made = std::fs::metadata(f).and_then(|m| m.modified()).unwrap();
        std::fs::File::options().write(true).open(&to).and_then(|t| t.set_modified(made)).unwrap();
    }
    println!("cargo:rerun-if-changed=../build/mirror.rs");
    out.join("app.slint")
}

fn main() {
    println!("cargo:rerun-if-changed=../lang");
    // the translations are lang/<code>/LC_MESSAGES/rattib.po: slint takes the domain from the package name
    std::env::set_var("CARGO_PKG_NAME", "rattib");
    slint_build::compile_with_config(
        mirrored_ui(),
        slint_build::CompilerConfiguration::new()
            .with_style("fluent".into())
            // Arabic is the source language; other languages live in lang/<code>/LC_MESSAGES/rattib.po
            .with_bundled_translations("../lang")
            .with_default_translation_context(slint_build::DefaultTranslationContext::None),
    )
    .expect("slint compile");
}
