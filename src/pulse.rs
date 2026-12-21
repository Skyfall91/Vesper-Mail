//! PULSE (Private User Link and Secure Exchange) listener and connection state machine.

use crate::{
    crypto::random_bytes,
    protocol::{self, Frame},
    pulse_session::{self, RecordLayer},
    state::AppState,
    veil,
};
use std::{
    io,
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

const AUTH: u16 = 1;
const LIST: u16 = 10;
const FETCH: u16 = 11;
const SEND: u16 = 12;
const SEEN: u16 = 13;
const DELETE: u16 = 14;
const SEND_LARGE: u16 = 15;
const MAX_CONNECTIONS: usize = 8;
const MAX_SEND_CONTENT_BYTES: usize = 5 * 1024 * 1024;

struct ConnectionGuard(Arc<AtomicUsize>);
impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
fn acquire_connection(active: &Arc<AtomicUsize>) -> Option<ConnectionGuard> {
    let mut current = active.load(Ordering::Acquire);
    loop {
        if current >= MAX_CONNECTIONS {
            return None;
        }
        match active.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(ConnectionGuard(active.clone())),
            Err(actual) => current = actual,
        }
    }
}

pub fn serve(state: Arc<AppState>) -> io::Result<()> {
    let port = std::env::var("PULSE_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(17443);
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    serve_listener(state, listener, None, port)
}

pub fn serve_listener(
    state: Arc<AppState>,
    listener: TcpListener,
    shutdown: Option<Arc<AtomicBool>>,
    port: u16,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let active = Arc::new(AtomicUsize::new(0));
    eprintln!("PULSE v1 listening locally on 127.0.0.1:{port}");
    while shutdown
        .as_ref()
        .is_none_or(|stop| !stop.load(Ordering::Acquire))
    {
        match listener.accept() {
            Ok((stream, _)) => {
                let Some(guard) = acquire_connection(&active) else {
                    drop(stream);
                    continue;
                };
                let s = state.clone();
                if let Err(error) =
                    thread::Builder::new()
                        .name("vesper-pulse".into())
                        .spawn(move || {
                            let _guard = guard;
                            if let Err(error) = connection(s, stream) {
                                eprintln!("PULSE connection failed: {error}");
                            }
                        })
                {
                    eprintln!("PULSE could not start a connection worker: {error}");
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn connection(state: Arc<AppState>, mut stream: TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let client_hello = Frame::read_from(&mut stream)?;
    let (server_hello, mut secure) =
        pulse_session::accept_client_hello(&state.server_identity, &client_hello)?;
    server_hello.write_to(&mut stream)?;
    let mut account: Option<String> = None;
    loop {
        let outer = match Frame::read_from(&mut stream) {
            Ok(frame) => frame,
            Err(e)
                if e.kind() == io::ErrorKind::UnexpectedEof
                    || e.kind() == io::ErrorKind::ConnectionReset
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let request = secure.open_receive(outer)?;
        if request.flags != 0 {
            write_secure_response(
                &mut stream,
                &mut secure,
                &request,
                400,
                b"request flags must be zero",
            )?;
            continue;
        }
        if request.opcode == 0 {
            let status = if request.payload.is_empty() { 200 } else { 400 };
            write_secure_response(&mut stream, &mut secure, &request, status, &[])?;
            return Ok(());
        }
        let (status, payload) = if request.opcode == AUTH {
            if account.is_some() {
                (400, b"already authenticated".to_vec())
            } else {
                match decode_pair(&request.payload) {
                    Some((user, _)) if user.is_empty() || user.len() > 320 => {
                        (400, b"invalid account name".to_vec())
                    }
                    Some((_, pass)) if pass.len() > 128 => (400, b"password too long".to_vec()),
                    Some((user, _)) if state.login_limiter.blocked(&user) => (
                        429,
                        b"too many failed sign-in attempts; wait one minute".to_vec(),
                    ),
                    Some((user, pass))
                        if state
                            .users
                            .lock()
                            .is_ok_and(|users| users.verify(&user, &pass)) =>
                    {
                        state.login_limiter.succeeded(&user);
                        account = Some(user.to_ascii_lowercase());
                        (200, b"authenticated".to_vec())
                    }
                    Some((user, _)) => {
                        state.login_limiter.failed(&user);
                        (401, b"invalid credentials".to_vec())
                    }
                    None => (400, b"malformed authentication request".to_vec()),
                }
            }
        } else if let Some(user) = account.as_deref() {
            dispatch(&state, user, &request)
        } else {
            (401, b"authenticate first".to_vec())
        };
        write_secure_response(&mut stream, &mut secure, &request, status, &payload)?;
    }
}

fn write_secure_response(
    stream: &mut TcpStream,
    secure: &mut RecordLayer,
    request: &Frame,
    status: u16,
    payload: &[u8],
) -> io::Result<()> {
    secure
        .seal_send(&protocol::response(request, status, payload))?
        .write_to(stream)
}

pub fn dispatch(state: &AppState, user: &str, request: &Frame) -> (u16, Vec<u8>) {
    match request.opcode {
        LIST => {
            let folder = if request.payload == b"Sent" {
                "Sent"
            } else {
                "INBOX"
            };
            match state.store.list_folder(user, folder) {
                Ok(items) => {
                    let mut out = Vec::new();
                    out.extend_from_slice(&(items.len() as u32).to_be_bytes());
                    for item in items {
                        out.extend_from_slice(&item.uid.to_be_bytes());
                        out.push(item.flags.iter().any(|f| f == "\\Seen") as u8);
                    }
                    (200, out)
                }
                Err(_) => (500, b"mailbox read failed".to_vec()),
            }
        }
        FETCH => {
            if request.payload.len() != 9 {
                return (400, b"fetch payload is folder byte and uid".to_vec());
            }
            let folder = if request.payload[0] == 1 {
                "Sent"
            } else {
                "INBOX"
            };
            let uid = u64::from_be_bytes(request.payload[1..9].try_into().unwrap());
            match state.store.read_folder(user, folder, uid) {
                Ok(raw) => (200, raw),
                Err(_) => (404, b"message not found".to_vec()),
            }
        }
        SEND => handle_send(state, user, &request.payload, false),
        SEND_LARGE => handle_send(state, user, &request.payload, true),
        SEEN => update_flag(state, user, &request.payload, true),
        DELETE => delete_message(state, user, &request.payload),
        _ => (404, b"unknown PULSE opcode".to_vec()),
    }
}

fn handle_send(
    state: &AppState,
    sender: &str,
    payload: &[u8],
    large_fields: bool,
) -> (u16, Vec<u8>) {
    let decoded = if large_fields {
        decode_three_u32(payload)
    } else {
        decode_three(payload)
    };
    let Some((recipient, subject, content)) = decoded else {
        return (400, b"malformed send request".to_vec());
    };
    if !state
        .users
        .lock()
        .is_ok_and(|users| users.contains(&recipient))
    {
        return (
            404,
            b"PULSE currently delivers to local accounts only".to_vec(),
        );
    }
    if subject != "Encrypted message" {
        return (
            400,
            b"outer subject must use the fixed privacy label".to_vec(),
        );
    }
    if content.len() > MAX_SEND_CONTENT_BYTES {
        return (413, b"message too large".to_vec());
    }
    let Some(envelope) = crate::crypto::base64_decode(&content) else {
        return (
            400,
            b"PULSE accepts only a valid Vesper Veil envelope".to_vec(),
        );
    };
    let Ok(signed) = veil::inspect(&envelope) else {
        return (
            400,
            b"PULSE accepts only a signature-verified Vesper Veil envelope".to_vec(),
        );
    };
    if !signed.identity.eq_ignore_ascii_case(sender) {
        return (
            403,
            b"envelope sender must match the authenticated PULSE account".to_vec(),
        );
    }
    let id = match random_bytes::<12>() {
        Ok(bytes) => bytes,
        Err(_) => return (500, b"secure random source unavailable".to_vec()),
    };
    let delivery_id: String = id.iter().map(|b| format!("{b:02x}")).collect();
    let raw = format!(
        "From: {sender}\r\nTo: {recipient}\r\nDate: {}\r\nSubject: {subject}\r\nX-PULSE-ID: {delivery_id}\r\nMIME-Version: 1.0\r\nContent-Type: application/vnd.vesper.veil; version=1\r\nContent-Transfer-Encoding: base64\r\n\r\n{content}\r\n",
        crate::client::rfc5322_date_now()
    );
    if state.store.save(&[recipient], raw.as_bytes()).is_err()
        || state
            .store
            .save_folder(&[sender.to_owned()], "Sent", raw.as_bytes())
            .is_err()
    {
        return (500, b"message storage failed".to_vec());
    }
    (201, b"queued".to_vec())
}

fn update_flag(state: &AppState, user: &str, payload: &[u8], seen: bool) -> (u16, Vec<u8>) {
    if payload.len() != 9 {
        return (400, b"invalid flag request".to_vec());
    }
    let folder = if payload[0] == 1 { "Sent" } else { "INBOX" };
    let uid = u64::from_be_bytes(payload[1..9].try_into().unwrap());
    let mut flags = state
        .store
        .list_folder(user, folder)
        .ok()
        .and_then(|items| items.into_iter().find(|m| m.uid == uid).map(|m| m.flags))
        .unwrap_or_default();
    flags.retain(|f| f != "\\Seen");
    if seen {
        flags.push("\\Seen".into())
    }
    match state.store.set_flags_folder(user, folder, uid, &flags) {
        Ok(()) => (200, Vec::new()),
        Err(_) => (404, b"message not found".to_vec()),
    }
}
fn delete_message(state: &AppState, user: &str, payload: &[u8]) -> (u16, Vec<u8>) {
    if payload.len() != 9 {
        return (400, b"invalid delete request".to_vec());
    }
    let folder = if payload[0] == 1 { "Sent" } else { "INBOX" };
    let uid = u64::from_be_bytes(payload[1..9].try_into().unwrap());
    match state.store.expunge_folder(user, folder, &[uid]) {
        Ok(()) => (200, Vec::new()),
        Err(_) => (500, b"delete failed".to_vec()),
    }
}
fn decode_pair(bytes: &[u8]) -> Option<(String, String)> {
    let mut p = 0;
    let a = take_string(bytes, &mut p)?;
    let b = take_string(bytes, &mut p)?;
    (p == bytes.len()).then_some((a, b))
}
fn decode_three(bytes: &[u8]) -> Option<(String, String, String)> {
    let mut p = 0;
    let a = take_string(bytes, &mut p)?;
    let b = take_string(bytes, &mut p)?;
    let c = take_string(bytes, &mut p)?;
    (p == bytes.len()).then_some((a, b, c))
}
fn decode_three_u32(bytes: &[u8]) -> Option<(String, String, String)> {
    let mut p = 0;
    let a = take_string_u32(bytes, &mut p)?;
    let b = take_string_u32(bytes, &mut p)?;
    let c = take_string_u32(bytes, &mut p)?;
    (p == bytes.len()).then_some((a, b, c))
}
fn take_string(bytes: &[u8], p: &mut usize) -> Option<String> {
    let end = p.checked_add(2)?;
    let n = u16::from_be_bytes(bytes.get(*p..end)?.try_into().ok()?) as usize;
    *p = end;
    let end = p.checked_add(n)?;
    let s = std::str::from_utf8(bytes.get(*p..end)?).ok()?.to_owned();
    *p = end;
    Some(s)
}
fn take_string_u32(bytes: &[u8], p: &mut usize) -> Option<String> {
    let end = p.checked_add(4)?;
    let n = u32::from_be_bytes(bytes.get(*p..end)?.try_into().ok()?) as usize;
    *p = end;
    let end = p.checked_add(n)?;
    let s = std::str::from_utf8(bytes.get(*p..end)?).ok()?.to_owned();
    *p = end;
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::{decode_three, decode_three_u32};

    fn fields_u16(values: [&str; 3]) -> Vec<u8> {
        let mut out = Vec::new();
        for value in values {
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        out
    }

    fn fields_u32(values: [&str; 3]) -> Vec<u8> {
        let mut out = Vec::new();
        for value in values {
            out.extend_from_slice(&(value.len() as u32).to_be_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        out
    }

    #[test]
    fn legacy_send_keeps_its_u16_field_encoding() {
        assert_eq!(
            decode_three(&fields_u16(["a", "b", "c"])),
            Some(("a".into(), "b".into(), "c".into()))
        );
    }

    #[test]
    fn large_send_accepts_u32_fields_and_rejects_trailing_data() {
        let long = "x".repeat(70_000);
        let bytes = fields_u32(["a", "Encrypted message", &long]);
        assert_eq!(decode_three_u32(&bytes).unwrap().2.len(), long.len());
        let mut malformed = fields_u32(["a", "b", "c"]);
        malformed.push(0);
        assert!(decode_three_u32(&malformed).is_none());
    }
}
