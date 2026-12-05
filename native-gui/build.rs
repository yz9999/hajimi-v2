use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../ui/assets/images/tray_icon.ico");
    let target = env::var("TARGET").unwrap_or_default();
    if target.contains("windows-gnu") {
        let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
        let rc_path = out_dir.join("hajimi_app.rc");
        let obj_path = out_dir.join("hajimi_app_rc.o");
        if let Ok(ico_path) = PathBuf::from("../ui/assets/images/tray_icon.ico").canonicalize() {
            let _ = fs::write(&rc_path, format!("1 ICON \"{}\"\n", ico_path.display()));
            let windres_candidates = if target.starts_with("aarch64") {
                ["aarch64-w64-mingw32-windres", "llvm-windres", "windres"]
            } else {
                ["x86_64-w64-mingw32-windres", "llvm-windres", "windres"]
            };
            for tool in windres_candidates {
                if let Ok(st) = Command::new(tool)
                    .args([rc_path.to_str().unwrap(), "-O", "coff", "-o", obj_path.to_str().unwrap()])
                    .status()
                {
                    if st.success() {
                        println!("cargo:rustc-link-arg-bins={}", obj_path.display());
                        break;
                    }
                }
            }
        }
    }
}
