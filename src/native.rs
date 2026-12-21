//! Embedding boundary for first-party native platform shells.

use crate::{crypto::SecretVec, pulse, setup, state::AppState, web};
use std::{
    ffi::{CStr, c_char, c_void},
    io,
    net::TcpListener,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
};

const WEB_PORT: u16 = 8080;
const PULSE_PORT: u16 = 17443;

pub struct EmbeddedService {
    shutdown: Arc<AtomicBool>,
    workers: Vec<JoinHandle<()>>,
}

impl EmbeddedService {
    pub fn start(data_dir: &Path) -> io::Result<Self> {
        let state = Arc::new(AppState::load_from(data_dir)?);
        let pulse_listener = TcpListener::bind(("127.0.0.1", PULSE_PORT))?;
        let web_listener = TcpListener::bind(("127.0.0.1", WEB_PORT))?;
        let shutdown = Arc::new(AtomicBool::new(false));

        let pulse_shutdown = shutdown.clone();
        let pulse_state = state.clone();
        let pulse_worker = thread::Builder::new()
            .name("vesper-pulse-native".into())
            .spawn(move || {
                if let Err(error) = pulse::serve_listener(
                    pulse_state,
                    pulse_listener,
                    Some(pulse_shutdown),
                    PULSE_PORT,
                ) {
                    eprintln!("Native PULSE listener stopped: {error}");
                }
            })?;

        let web_shutdown = shutdown.clone();
        let web_worker = match thread::Builder::new()
            .name("vesper-web-native".into())
            .spawn(move || {
                if let Err(error) =
                    web::serve_listener(state, web_listener, Some(web_shutdown), WEB_PORT)
                {
                    eprintln!("Native browser adapter stopped: {error}");
                }
            }) {
            Ok(worker) => worker,
            Err(error) => {
                shutdown.store(true, Ordering::Release);
                let _ = pulse_worker.join();
                return Err(error);
            }
        };

        Ok(Self {
            shutdown,
            workers: vec![pulse_worker, web_worker],
        })
    }
}

impl Drop for EmbeddedService {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

unsafe fn utf8_c_string<'a>(value: *const c_char) -> Option<&'a str> {
    if value.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(value) }.to_str().ok()
}

/// Create a local account store for the native app onboarding screen.
/// Return 0 on success and a nonzero value on validation or storage failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vesper_setup_local(
    data_dir: *const c_char,
    mailbox_name: *const c_char,
    password: *const c_char,
) -> i32 {
    let Some(data_dir) = (unsafe { utf8_c_string(data_dir) }) else {
        return 1;
    };
    let Some(mailbox_name) = (unsafe { utf8_c_string(mailbox_name) }) else {
        return 1;
    };
    let Some(password) = (unsafe { utf8_c_string(password) }) else {
        return 1;
    };
    let password = SecretVec(password.as_bytes().to_vec());
    match setup::create_local(Path::new(data_dir), mailbox_name, &password.0) {
        Ok(_) => 0,
        Err(_) => 2,
    }
}

/// Start the loopback-only browser and PULSE listeners inside the calling app process.
/// The returned opaque handle must be passed once to `vesper_service_stop`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vesper_service_start(data_dir: *const c_char) -> *mut c_void {
    let Some(data_dir) = (unsafe { utf8_c_string(data_dir) }) else {
        return std::ptr::null_mut();
    };
    match EmbeddedService::start(&PathBuf::from(data_dir)) {
        Ok(service) => Box::into_raw(Box::new(service)).cast(),
        Err(error) => {
            eprintln!("Could not start embedded Vesper Mail: {error}");
            std::ptr::null_mut()
        }
    }
}

/// Stop the embedded listeners and release their service state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vesper_service_stop(handle: *mut c_void) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle.cast::<EmbeddedService>()) });
    }
}
