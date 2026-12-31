use snell_rs::{config::Config, run};
use std::{path::Path, process::ExitCode};

const USAGE: &str = "Usage: snell-rs -c <snell.conf> [-v]

  -c <file>   configuration file, same format as the official snell-server
  -v          log requests that failed or were slow, with their targets
  --version   print the version

STATE_DIRECTORY names the directory for replay records; StateDirectory= in a
systemd unit sets it.";

fn main() -> ExitCode {
    match start() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // 不能等：卡在这里，进程就退不掉，也就没有人来重启它
            snell_rs::log(format_args!("{e}"));
            ExitCode::FAILURE
        }
    }
}

fn start() -> Result<(), String> {
    let (mut path, mut verbose) = (None, false);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" => path = args.next(),
            "-v" => verbose = true,
            "--version" => {
                println!("snell-rs {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            _ => return Err(USAGE.into()),
        }
    }
    let path = path.ok_or(USAGE)?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let config = Config::parse(&text).map_err(|e| format!("{path} {e}"))?;
    let state = std::env::var_os("STATE_DIRECTORY");

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let runtime = runtime.map_err(|e| format!("cannot start: {e}"))?;
    runtime.block_on(run(config, state.as_deref().map(Path::new), verbose))
}
