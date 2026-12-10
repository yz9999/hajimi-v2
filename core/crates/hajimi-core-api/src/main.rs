use hajimi_core::RuntimeEngine;
use std::{env, fs, thread, time::Duration};

fn main() {
    let conf_path = env::args().nth(1).unwrap_or_else(|| "hajimi.conf".to_string());
    let engine = RuntimeEngine::new();
    if let Ok(text) = fs::read_to_string(&conf_path) {
        if let Err(e) = engine.load_config(&text) {
            eprintln!("[hajimi-core] configuration parse failed: {e}");
            std::process::exit(1);
        }
    }
    if let Err(e) = engine.start() {
        eprintln!("[hajimi-core] startup error: {e}");
        std::process::exit(1);
    }
    let (socks, http, ctrl) = engine.bound_ports();
    println!(
        "[hajimi-core] active -> HTTP={:?}, SOCKS5={:?}, ExternalController={:?}",
        http, socks, ctrl
    );
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}
