mod cli;
mod cmd;
mod dispatch;
mod output;
mod session;
mod token;

use std::process::ExitCode;

use serde_json::json;

fn main() -> ExitCode {
    let json_mode = std::env::args().any(|arg| arg == "--json");
    match dispatch::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if json_mode {
                println!("{}", json!({"ok": false, "error": err}));
            } else {
                eprintln!("{err}");
            }
            ExitCode::FAILURE
        }
    }
}
