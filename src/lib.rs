mod auth;
mod backup;
mod client;
mod config;
mod crypto;
mod native;
mod platform;
mod pqc;
mod protocol;
mod pulse;
mod pulse_session;
mod setup;
mod state;
mod storage;
mod vault;
mod veil;
mod web;

use std::{io, path::PathBuf, sync::Arc, thread};

/// Run Vesper Mail's command line or foreground service.
pub fn run() -> io::Result<()> {
    let data_dir = std::env::var_os("MAIL_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("data"));
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("setup") => return setup::run(&data_dir),
        Some("add-user") => return setup::add_user(&data_dir),
        _ => (),
    }
    if client::run(&args, &data_dir)? {
        return Ok(());
    }
    if !args.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Unknown command: {} (run `vesper-mail help`)", args[0]),
        ));
    }
    let state = Arc::new(state::AppState::load()?);
    let pulse_server = {
        let s = state.clone();
        thread::spawn(move || pulse::serve(s))
    };
    let web = {
        let s = state.clone();
        thread::spawn(move || self::web::serve(s))
    };
    pulse_server
        .join()
        .map_err(|_| io::Error::other("PULSE listener panicked"))??;
    web.join()
        .map_err(|_| io::Error::other("browser app listener panicked"))??;
    Ok(())
}
