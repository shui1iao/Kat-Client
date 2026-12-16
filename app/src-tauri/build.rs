use std::{env, path::PathBuf, process::Command};

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var_os("CARGO_FEATURE_DESKTOP").is_none()
    {
        return;
    }
    for resource in ["icons/icon.ico", "Kat.manifest", "Kat.rc"] {
        println!("cargo:rerun-if-changed={resource}");
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("Kat.res");
    let status = Command::new("llvm-rc")
        .args(["/no-preprocess", "/FO"])
        .arg(&out)
        .arg("Kat.rc")
        .status()
        .expect("llvm-rc required for Kat resources");
    assert!(status.success(), "failed to compile Kat resources");
    println!("cargo:rustc-link-arg-bin=kat-desktop={}", out.display());
}
