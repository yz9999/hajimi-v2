use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn append_res_record(out: &mut Vec<u8>, type_id: u16, name_id: u16, mem_flags: u16, lang_id: u16, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&32u32.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&type_id.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&name_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&mem_flags.to_le_bytes());
    out.extend_from_slice(&lang_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn utf16le_nul(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for u in s.encode_utf16().chain(std::iter::once(0u16)) {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn build_version_node(w_type: u16, key: &str, val: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + val.len());
    buf.extend_from_slice(&0u16.to_le_bytes());
    let val_len_field = if w_type == 1 {
        (val.len() / 2) as u16
    } else {
        val.len() as u16
    };
    buf.extend_from_slice(&val_len_field.to_le_bytes());
    buf.extend_from_slice(&w_type.to_le_bytes());
    buf.extend_from_slice(&utf16le_nul(key));
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
    if !val.is_empty() {
        buf.extend_from_slice(val);
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
    }
    for ch in children {
        buf.extend_from_slice(ch);
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
    }
    let total = (buf.len() as u16).to_le_bytes();
    buf[0] = total[0];
    buf[1] = total[1];
    buf
}

fn build_win32_res_with_icon_and_version(
    ico_bytes: &[u8],
    ver_str: &str,
    file_desc: &str,
    internal_name: &str,
    orig_filename: &str,
) -> Vec<u8> {
    assert!(
        ico_bytes.len() >= 6 && ico_bytes[0..4] == [0, 0, 1, 0],
        "invalid Win32 .ico header"
    );
    let count = u16::from_le_bytes([ico_bytes[4], ico_bytes[5]]) as usize;
    assert!(count > 0 && ico_bytes.len() >= 6 + count * 16, "truncated .ico directory");

    let mut res = Vec::with_capacity(ico_bytes.len() + 2048);
    // Mandatory 32-byte empty lead-in record for 32-bit Win32 .res format
    append_res_record(&mut res, 0, 0, 0, 0, &[]);

    let mut grp = Vec::with_capacity(6 + count * 14);
    grp.extend_from_slice(&0u16.to_le_bytes());
    grp.extend_from_slice(&1u16.to_le_bytes());
    grp.extend_from_slice(&(count as u16).to_le_bytes());

    for i in 0..count {
        let off = 6 + i * 16;
        let sz = u32::from_le_bytes(ico_bytes[off + 8..off + 12].try_into().unwrap()) as usize;
        let doff = u32::from_le_bytes(ico_bytes[off + 12..off + 16].try_into().unwrap()) as usize;
        assert!(doff + sz <= ico_bytes.len(), "truncated .ico frame #{i}");
        let id = (i + 1) as u16;
        // RT_ICON = 3
        append_res_record(&mut res, 3, id, 0x1010, 0x0409, &ico_bytes[doff..doff + sz]);
        grp.extend_from_slice(&ico_bytes[off..off + 12]);
        grp.extend_from_slice(&id.to_le_bytes());
    }
    // RT_GROUP_ICON = 14, MAINICON ID = 1
    append_res_record(&mut res, 14, 1, 0x1030, 0x0409, &grp);

    let mut nums = [0u16; 4];
    for (idx, part) in ver_str.split('.').take(4).enumerate() {
        nums[idx] = part
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse::<u16>()
            .unwrap_or(0);
    }
    let ver_ms = ((nums[0] as u32) << 16) | (nums[1] as u32);
    let ver_ls = ((nums[2] as u32) << 16) | (nums[3] as u32);
    let ver_quad = format!("{}.{}.{}.{}", nums[0], nums[1], nums[2], nums[3]);

    let mut fixed = Vec::with_capacity(52);
    fixed.extend_from_slice(&0xFEEF_04BDu32.to_le_bytes());
    fixed.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    fixed.extend_from_slice(&ver_ms.to_le_bytes());
    fixed.extend_from_slice(&ver_ls.to_le_bytes());
    fixed.extend_from_slice(&ver_ms.to_le_bytes());
    fixed.extend_from_slice(&ver_ls.to_le_bytes());
    fixed.extend_from_slice(&0x3Fu32.to_le_bytes());
    fixed.extend_from_slice(&0u32.to_le_bytes());
    fixed.extend_from_slice(&0x0004_0004u32.to_le_bytes()); // VOS_NT_WINDOWS32
    fixed.extend_from_slice(&1u32.to_le_bytes()); // VFT_APP
    fixed.extend_from_slice(&0u32.to_le_bytes());
    fixed.extend_from_slice(&0u32.to_le_bytes());
    fixed.extend_from_slice(&0u32.to_le_bytes());

    let pairs = [
        ("CompanyName", "Hajimi Open Source"),
        ("FileDescription", file_desc),
        ("FileVersion", ver_quad.as_str()),
        ("InternalName", internal_name),
        ("LegalCopyright", "Apache-2.0"),
        ("OriginalFilename", orig_filename),
        ("ProductName", "Hajimi Desktop"),
        ("ProductVersion", ver_str),
    ];
    let str_nodes: Vec<Vec<u8>> = pairs
        .iter()
        .map(|(k, v)| build_version_node(1, k, &utf16le_nul(v), &[]))
        .collect();
    let str_table = build_version_node(1, "040904B0", &[], &str_nodes);
    let sfi = build_version_node(1, "StringFileInfo", &[], &[str_table]);
    let var_node = build_version_node(0, "Translation", &[0x09, 0x04, 0xB0, 0x04], &[]);
    let vfi = build_version_node(1, "VarFileInfo", &[], &[var_node]);
    let ver_root = build_version_node(0, "VS_VERSION_INFO", &fixed, &[sfi, vfi]);
    // RT_VERSION = 16, ID = 1
    append_res_record(&mut res, 16, 1, 0x1030, 0x0409, &ver_root);
    res
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico_file = manifest_dir.join("../ui/assets/images/tray_icon.ico");
    println!("cargo:rerun-if-changed={}", ico_file.display());
    println!("cargo:rerun-if-env-changed=HAJIMI_WIN_DAEMON_EXE");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if env::var_os("CARGO_FEATURE_EMBED_WIN_BUNDLE").is_some() && target_os == "windows" {
        if let Some(val) = env::var_os("HAJIMI_WIN_DAEMON_EXE").filter(|v| !v.is_empty()) {
            let daemon_path = PathBuf::from(&val);
            if daemon_path.is_file() {
                println!("cargo:rerun-if-changed={}", daemon_path.display());
            } else {
                println!(
                    "cargo:warning=HAJIMI_WIN_DAEMON_EXE points to non-existent file `{}`",
                    daemon_path.display()
                );
            }
        }
    }

    if target_os == "windows" {
        let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
        let ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "1.0.4".to_string());
        let ico_bytes = fs::read(&ico_file)
            .unwrap_or_else(|e| panic!("failed to read Windows icon {}: {e}", ico_file.display()));
        let res_bytes = build_win32_res_with_icon_and_version(
            &ico_bytes,
            &ver,
            "Hajimi Desktop",
            "Hajimi-Desktop",
            "Hajimi-Desktop.exe",
        );
        let res_path = out_dir.join("hajimi_desktop_icon.res");
        fs::write(&res_path, &res_bytes).expect("failed to write hajimi_desktop_icon.res");

        let target = env::var("TARGET").unwrap_or_default();
        if target.contains("windows-gnu") {
            let obj_path = out_dir.join("hajimi_desktop_icon.o");
            let windres_candidates = if target.starts_with("aarch64") {
                ["aarch64-w64-mingw32-windres", "llvm-windres", "windres"]
            } else {
                ["x86_64-w64-mingw32-windres", "llvm-windres", "windres"]
            };
            let mut linked = false;
            for tool in windres_candidates {
                if let Ok(st) = Command::new(tool)
                    .args([
                        res_path.to_str().unwrap(),
                        "-O",
                        "coff",
                        "-o",
                        obj_path.to_str().unwrap(),
                    ])
                    .status()
                {
                    if st.success() && Path::new(&obj_path).is_file() {
                        println!("cargo:rustc-link-arg-bins={}", obj_path.display());
                        linked = true;
                        break;
                    }
                }
            }
            assert!(linked, "windows-gnu windres failed to convert .res to COFF .o");
        } else {
            // MSVC `link.exe` and `lld-link.exe` natively link Win32 `.res` files into PE `.rsrc`!
            println!("cargo:rustc-link-arg-bins={}", res_path.display());
        }
    }
}
