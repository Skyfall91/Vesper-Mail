//! Tiny first-party HTTP adapter for browsers. It translates UI calls to PULSE operations.

use crate::{
    crypto::{hex, random_bytes},
    protocol::Frame,
    pulse, setup,
    state::AppState,
};
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const MAX_REQUEST: usize = 8 * 1024 * 1024;
const MAX_HEADER: usize = 16 * 1024;
const MAX_LOGIN_BODY: usize = 8 * 1024;
const MAX_CONNECTIONS: usize = 8;
const MAX_SESSIONS: usize = 4096;
const INDEX: &str = include_str!("../web/index.html");
const APP: &str = include_str!("../web/app.js");
const CSS: &str = include_str!("../web/app.css");
const WORKER: &str = include_str!("../web/crypto-worker.js");
const SERVICE_WORKER: &str = include_str!("../web/sw.js");
const MANIFEST: &str = include_str!("../web/manifest.json");
const ENCRYPTION_DOC: &str = include_str!("../docs/ENCRYPTION.md");
const ARCHITECTURE_DOC: &str = include_str!("../docs/ARCHITECTURE.md");
const PULSE_DOC: &str = include_str!("../docs/PULSE_PROTOCOL.md");
const OPERATIONS_DOC: &str = include_str!("../docs/OPERATIONS.md");
const FIRST_STEPS_DOC: &str = include_str!("../docs/ERSTE_SCHRITTE.md");
const SECURITY_DOC: &str = include_str!("../docs/SECURITY_REVIEW.md");
const VEIL_DOC: &str = include_str!("../docs/VESPER_VEIL_FORMAT.md");
const WASM: &[u8] = include_bytes!("../web/vesper.wasm");
type Sessions = Arc<Mutex<HashMap<String, (String, Instant)>>>;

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

struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

pub fn serve(state: Arc<AppState>) -> io::Result<()> {
    let port = std::env::var("WEB_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);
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
    let sessions: Sessions = Arc::new(Mutex::new(HashMap::new()));
    let active = Arc::new(AtomicUsize::new(0));
    eprintln!("Vesper Mail browser app: http://127.0.0.1:{port}");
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
                let a = sessions.clone();
                if let Err(error) =
                    thread::Builder::new()
                        .name("vesper-http".into())
                        .spawn(move || {
                            let _guard = guard;
                            let _ = connection(s, a, stream);
                        })
                {
                    eprintln!("Web server could not start a connection worker: {error}");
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

fn connection(state: Arc<AppState>, sessions: Sessions, mut stream: TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(20)))?;
    stream.set_write_timeout(Some(Duration::from_secs(20)))?;
    let req = match read_request(&mut stream) {
        Ok(r) => r,
        Err(_) => {
            return response(
                &mut stream,
                400,
                "text/plain; charset=utf-8",
                b"Ungueltige Anfrage",
                None,
            );
        }
    };
    let port = std::env::var("WEB_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(8080);
    let host = req.headers.get("host").map(String::as_str).unwrap_or("");
    if host != format!("127.0.0.1:{port}") && host != format!("localhost:{port}") {
        return response(&mut stream, 421, "text/plain", b"Host not allowed", None);
    }
    if req.method == "POST" {
        let expected_origin = format!("http://{host}");
        if req.headers.get("origin").map(String::as_str) != Some(expected_origin.as_str()) {
            return response(&mut stream, 403, "text/plain", b"Origin not allowed", None);
        }
        if req
            .headers
            .get("sec-fetch-site")
            .is_some_and(|v| v == "cross-site")
        {
            return response(
                &mut stream,
                403,
                "text/plain",
                b"Cross-site request blocked",
                None,
            );
        }
        if !req.body.is_empty()
            && !req
                .headers
                .get("content-type")
                .is_some_and(|v| v.eq_ignore_ascii_case("application/x-www-form-urlencoded"))
        {
            return response(
                &mut stream,
                415,
                "text/plain",
                b"Unsupported request content type",
                None,
            );
        }
        if matches!(req.path.as_str(), "/api/login" | "/api/register")
            && req.body.len() > MAX_LOGIN_BODY
        {
            return response(
                &mut stream,
                413,
                "text/plain",
                b"Sign-in request too large",
                None,
            );
        }
    }
    if req.method == "GET" && req.path == "/vesper.wasm" {
        return response(&mut stream, 200, "application/wasm", WASM, None);
    }
    let (status, ctype, body, cookie) = route(&state, &sessions, &req);
    response(
        &mut stream,
        status,
        ctype,
        body.as_bytes(),
        cookie.as_deref(),
    )
}

fn route(
    state: &AppState,
    sessions: &Sessions,
    req: &Request,
) -> (u16, &'static str, String, Option<String>) {
    let path = req
        .path
        .split_once('?')
        .map_or(req.path.as_str(), |(path, _)| path);
    match (req.method.as_str(), path) {
        ("GET", "/") => (200, "text/html; charset=utf-8", INDEX.into(), None),
        ("GET", "/api/local-account") => {
            let Ok(users) = state.users.lock() else {
                return (
                    500,
                    "application/json",
                    json_error("Could not read the local mailbox address."),
                    None,
                );
            };
            let query = req.path.split_once('?').map_or("", |(_, query)| query);
            let preferred = form(query.as_bytes()).remove("preferred");
            let account = preferred
                .filter(|address| users.contains(address))
                .or_else(|| users.first_address().map(str::to_owned));
            match account {
                Some(address) => (
                    200,
                    "application/json",
                    format!("{{\"account\":{}}}", json(&address)),
                    None,
                ),
                None => (
                    404,
                    "application/json",
                    json_error("No mailbox exists."),
                    None,
                ),
            }
        }
        ("GET", "/app.js") => (200, "text/javascript; charset=utf-8", APP.into(), None),
        ("GET", "/app.css") => (200, "text/css; charset=utf-8", CSS.into(), None),
        ("GET", "/crypto-worker.js") => {
            (200, "text/javascript; charset=utf-8", WORKER.into(), None)
        }
        ("GET", "/sw.js") => (
            200,
            "text/javascript; charset=utf-8",
            SERVICE_WORKER.into(),
            None,
        ),
        ("GET", "/manifest.json") => (200, "application/manifest+json", MANIFEST.into(), None),
        ("GET", "/docs/ENCRYPTION.md") => (
            200,
            "text/markdown; charset=utf-8",
            ENCRYPTION_DOC.into(),
            None,
        ),
        ("GET", "/docs/ARCHITECTURE.md") => (
            200,
            "text/markdown; charset=utf-8",
            ARCHITECTURE_DOC.into(),
            None,
        ),
        ("GET", "/docs/PULSE_PROTOCOL.md") => {
            (200, "text/markdown; charset=utf-8", PULSE_DOC.into(), None)
        }
        ("GET", "/docs/OPERATIONS.md") => (
            200,
            "text/markdown; charset=utf-8",
            OPERATIONS_DOC.into(),
            None,
        ),
        ("GET", "/docs/ERSTE_SCHRITTE.md") => (
            200,
            "text/markdown; charset=utf-8",
            FIRST_STEPS_DOC.into(),
            None,
        ),
        ("GET", "/docs/SECURITY_REVIEW.md") => (
            200,
            "text/markdown; charset=utf-8",
            SECURITY_DOC.into(),
            None,
        ),
        ("GET", "/docs/VESPER_VEIL_FORMAT.md") => {
            (200, "text/markdown; charset=utf-8", VEIL_DOC.into(), None)
        }
        ("POST", "/api/login") => {
            let fields = form(&req.body);
            let user = fields
                .get("account")
                .cloned()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let pass = fields.get("password").cloned().unwrap_or_default();
            if user.is_empty() || user.len() > 320 || pass.len() > 128 {
                return (
                    400,
                    "application/json",
                    json_error("Invalid account or password length."),
                    None,
                );
            }
            if state.login_limiter.blocked(&user) {
                return (
                    429,
                    "application/json",
                    json_error("Too many failed sign-in attempts. Wait one minute."),
                    None,
                );
            }
            let valid = state
                .users
                .lock()
                .is_ok_and(|users| users.verify(&user, &pass));
            if !valid {
                state.login_limiter.failed(&user);
                return (401, "application/json", json_error("Sign-in failed."), None);
            }
            state.login_limiter.succeeded(&user);
            login_response(sessions, user)
        }
        ("POST", "/api/register") => {
            let fields = form(&req.body);
            let mailbox_name = fields.get("mailbox").map(String::as_str).unwrap_or("");
            let password = fields.get("password").map(String::as_str).unwrap_or("");
            let Some(user) = setup::address_for_name(mailbox_name, &state.domain) else {
                return (
                    400,
                    "application/json",
                    json_error("Choose a valid mailbox name."),
                    None,
                );
            };
            let result = match state.users.lock() {
                Ok(mut users) => users
                    .register(&user, password)
                    .map_err(|error| error.kind()),
                Err(_) => Err(std::io::ErrorKind::Other),
            };
            match result {
                Ok(()) => login_response(sessions, user),
                Err(std::io::ErrorKind::AlreadyExists) => (
                    409,
                    "application/json",
                    json_error("Mailbox already exists. Choose a different name."),
                    None,
                ),
                Err(std::io::ErrorKind::InvalidInput) => (
                    400,
                    "application/json",
                    json_error("Use a password with at least 12 and no more than 128 bytes."),
                    None,
                ),
                Err(_) => (
                    500,
                    "application/json",
                    json_error("Could not create the mailbox."),
                    None,
                ),
            }
        }
        ("POST", "/api/logout") => {
            if let Some(token) = cookie_token(req) {
                if let Ok(mut map) = sessions.lock() {
                    map.remove(&token);
                }
            }
            (
                200,
                "application/json",
                "{\"ok\":true}".into(),
                Some(
                    "Set-Cookie: vesper-mail=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0".into(),
                ),
            )
        }
        ("GET", path) if path.starts_with("/api/") => {
            let Some(user) = authenticated(sessions, req) else {
                return (401, "application/json", json_error("Please sign in."), None);
            };
            api_get(state, &user, req)
        }
        ("POST", path) if path.starts_with("/api/") => {
            let Some(user) = authenticated(sessions, req) else {
                return (401, "application/json", json_error("Please sign in."), None);
            };
            api_post(state, &user, req)
        }
        _ => (404, "text/plain; charset=utf-8", "Not found.".into(), None),
    }
}

fn login_response(
    sessions: &Sessions,
    user: String,
) -> (u16, &'static str, String, Option<String>) {
    let token = match random_bytes::<32>() {
        Ok(v) => hex(&v),
        Err(_) => {
            return (
                500,
                "application/json",
                json_error("Secure random generator unavailable."),
                None,
            );
        }
    };
    let Ok(mut map) = sessions.lock() else {
        return (
            500,
            "application/json",
            json_error("Could not open a mailbox session."),
            None,
        );
    };
    map.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(12 * 60 * 60));
    if map.len() >= MAX_SESSIONS {
        return (
            503,
            "application/json",
            json_error("Session capacity reached. Try again later."),
            None,
        );
    }
    map.insert(token.clone(), (user, Instant::now()));
    (
        200,
        "application/json",
        "{\"ok\":true}".into(),
        Some(format!(
            "Set-Cookie: vesper-mail={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200"
        )),
    )
}

fn api_get(
    state: &AppState,
    user: &str,
    req: &Request,
) -> (u16, &'static str, String, Option<String>) {
    let (path, query) = req.path.split_once('?').unwrap_or((&req.path, ""));
    let q = form(query.as_bytes());
    let folder = if q.get("folder").is_some_and(|v| v == "Sent") {
        "Sent"
    } else {
        "INBOX"
    };
    let folder_byte = if folder == "Sent" { 1 } else { 0 };
    if path == "/api/messages" {
        let frame = Frame {
            flags: 0,
            opcode: 10,
            request_id: 1,
            payload: folder.as_bytes().to_vec(),
        };
        let (code, data) = pulse::dispatch(state, user, &frame);
        if code != 200 || data.len() < 4 {
            return (
                code,
                "application/json",
                json_error("Could not load mailbox."),
                None,
            );
        }
        let n = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
        let mut rows = String::new();
        for i in 0..n {
            let at = 4 + i * 9;
            if at + 9 > data.len() {
                break;
            }
            let uid = u64::from_be_bytes(data[at..at + 8].try_into().unwrap());
            let flags = data[at + 8];
            let raw = fetch(state, user, folder_byte, uid).unwrap_or_default();
            let (headers, _) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
            let from = header(headers, "From");
            let to = header(headers, "To");
            let subject = header(headers, "Subject");
            let date = header(headers, "Date");
            if !rows.is_empty() {
                rows.push(',')
            }
            rows.push_str(&format!(
                "{{\"uid\":{uid},\"seen\":{},\"from\":{},\"to\":{},\"subject\":{},\"date\":{}}}",
                flags != 0,
                json(&from),
                json(&to),
                json(&subject),
                json(&date)
            ));
        }
        return (
            200,
            "application/json",
            format!("{{\"folder\":{},\"messages\":[{}]}}", json(folder), rows),
            None,
        );
    }
    if path == "/api/message" {
        let Some(uid) = q.get("uid").and_then(|v| v.parse::<u64>().ok()) else {
            return (
                400,
                "application/json",
                json_error("Invalid message ID."),
                None,
            );
        };
        return match fetch(state, user, folder_byte, uid) {
            Some(raw) => (
                200,
                "application/json",
                format!("{{\"raw\":{}}}", json(&raw)),
                None,
            ),
            None => (
                404,
                "application/json",
                json_error("Message not found."),
                None,
            ),
        };
    }
    (
        404,
        "application/json",
        json_error("Unknown API request."),
        None,
    )
}

fn api_post(
    state: &AppState,
    user: &str,
    req: &Request,
) -> (u16, &'static str, String, Option<String>) {
    let (path, query) = req.path.split_once('?').unwrap_or((&req.path, ""));
    let q = form(query.as_bytes());
    let folder = if q.get("folder").is_some_and(|v| v == "Sent") {
        1
    } else {
        0
    };
    let uid = q
        .get("uid")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    if path == "/api/send" {
        let f = form(&req.body);
        let recipient = f
            .get("recipient")
            .cloned()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let subject = f.get("subject").cloned().unwrap_or_default();
        let encoded = f.get("content").map(String::as_str).unwrap_or_default();
        if encoded.len() > 7 * 1024 * 1024 {
            return (
                413,
                "application/json",
                json_error("Message exceeds the upload limit."),
                None,
            );
        }
        let Some(binary) = decode_hex(encoded) else {
            return (
                400,
                "application/json",
                json_error("Message encoding is invalid."),
                None,
            );
        };
        let content = base64_encode(&binary);
        let payload = three(&recipient, &subject, &content);
        let (code, _) = pulse::dispatch(
            state,
            user,
            &Frame {
                flags: 0,
                opcode: 15,
                request_id: 1,
                payload,
            },
        );
        return (
            code,
            "application/json",
            if code == 201 {
                "{\"ok\":true}".into()
            } else {
                json_error("Send failed. Vesper Mail currently delivers only to local accounts.")
            },
            None,
        );
    }
    if path == "/api/seen" {
        if uid == 0 {
            return (
                400,
                "application/json",
                json_error("Invalid message ID."),
                None,
            );
        }
        let mut payload = vec![folder];
        payload.extend_from_slice(&uid.to_be_bytes());
        let (code, _) = pulse::dispatch(
            state,
            user,
            &Frame {
                flags: 0,
                opcode: 13,
                request_id: 1,
                payload,
            },
        );
        return (code, "application/json", "{\"ok\":true}".into(), None);
    }
    if path == "/api/delete" {
        if uid == 0 {
            return (
                400,
                "application/json",
                json_error("Invalid message ID."),
                None,
            );
        }
        let mut payload = vec![folder];
        payload.extend_from_slice(&uid.to_be_bytes());
        let (code, _) = pulse::dispatch(
            state,
            user,
            &Frame {
                flags: 0,
                opcode: 14,
                request_id: 1,
                payload,
            },
        );
        return (code, "application/json", "{\"ok\":true}".into(), None);
    }
    (
        404,
        "application/json",
        json_error("Unknown API request."),
        None,
    )
}
fn fetch(state: &AppState, user: &str, folder: u8, uid: u64) -> Option<String> {
    let mut p = vec![folder];
    p.extend_from_slice(&uid.to_be_bytes());
    let (c, b) = pulse::dispatch(
        state,
        user,
        &Frame {
            flags: 0,
            opcode: 11,
            request_id: 1,
            payload: p,
        },
    );
    (c == 200).then(|| String::from_utf8_lossy(&b).into_owned())
}
fn header(headers: &str, name: &str) -> String {
    headers
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
        .unwrap_or_default()
}
fn authenticated(sessions: &Sessions, req: &Request) -> Option<String> {
    let token = cookie_token(req)?;
    let mut map = sessions.lock().ok()?;
    let (user, created) = map.get(&token)?;
    if created.elapsed() > Duration::from_secs(12 * 60 * 60) {
        map.remove(&token);
        return None;
    }
    Some(user.clone())
}
fn cookie_token(req: &Request) -> Option<String> {
    req.headers
        .get("cookie")?
        .split(';')
        .find_map(|p| p.trim().strip_prefix("vesper-mail=").map(str::to_owned))
}
fn form(bytes: &[u8]) -> HashMap<String, String> {
    let text = String::from_utf8_lossy(bytes);
    text.split('&')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((decode(k), decode(v)))
        })
        .collect()
}
fn decode(input: &str) -> String {
    let mut out = Vec::new();
    let b = input.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' {
            out.push(b' ');
            i += 1
        } else if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(high), Some(low)) = (hex_digit(b[i + 1]), hex_digit(b[i + 2])) {
                out.push((high << 4) | low);
                i += 3
            } else {
                out.push(b[i]);
                i += 1
            }
        } else {
            out.push(b[i]);
            i += 1
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
fn three(a: &str, b: &str, c: &str) -> Vec<u8> {
    let mut o = Vec::new();
    for s in [a, b, c] {
        o.extend_from_slice(&(s.len() as u32).to_be_bytes());
        o.extend_from_slice(s.as_bytes())
    }
    o
}
fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    bytes
        .chunks_exact(2)
        .map(|pair| {
            let high = hex_digit(pair[0])?;
            let low = hex_digit(pair[1])?;
            Some((high << 4) | low)
        })
        .collect()
}
fn hex_digit(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}
fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = *chunk.get(1).unwrap_or(&0);
        let c = *chunk.get(2).unwrap_or(&0);
        output.push(TABLE[(a >> 2) as usize] as char);
        output.push(TABLE[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        output.push(if chunk.len() > 1 {
            TABLE[(((b & 15) << 2) | (c >> 6)) as usize] as char
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            TABLE[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    output
}
fn json(v: &str) -> String {
    let mut o = String::from("\"");
    for c in v.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c.is_control() => o.push(' '),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}
fn json_error(message: &str) -> String {
    format!("{{\"error\":{}}}", json(message))
}

fn read_request(stream: &mut TcpStream) -> io::Result<Request> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 8192];
    let mut header_end = None;
    let mut content_length = 0usize;
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete request",
            ));
        }
        bytes.extend_from_slice(&chunk[..n]);
        if bytes.len() > MAX_REQUEST + MAX_HEADER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request too large",
            ));
        }
        if header_end.is_none() {
            if bytes.len() > MAX_HEADER {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request headers too large",
                ));
            }
            if let Some(end_header) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = std::str::from_utf8(&bytes[..end_header])
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid headers"))?;
                let mut lines = head.split("\r\n");
                let first = lines.next().unwrap_or("");
                let parts: Vec<&str> = first.split_whitespace().collect();
                if parts.len() != 3 || parts[2] != "HTTP/1.1" || !parts[1].starts_with('/') {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid request line",
                    ));
                }
                let mut headers = HashMap::new();
                for line in lines {
                    if line.starts_with([' ', '\t']) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "folded headers are not accepted",
                        ));
                    }
                    let Some((name, value)) = line.split_once(':') else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed header",
                        ));
                    };
                    let name = name.trim();
                    let value = value.trim();
                    if name.is_empty()
                        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        || value.chars().any(|c| c.is_control() && c != '\t')
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid header value",
                        ));
                    }
                    let name = name.to_ascii_lowercase();
                    if headers.insert(name.clone(), value.to_owned()).is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "duplicate header",
                        ));
                    }
                }
                if headers.contains_key("transfer-encoding") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "transfer encoding is not accepted",
                    ));
                }
                content_length = match headers.get("content-length") {
                    Some(v) => v.parse::<usize>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid content length")
                    })?,
                    None => 0,
                };
                if content_length > MAX_REQUEST {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "request body too large",
                    ));
                }
                header_end = Some(end_header + 4);
            }
        }
        if let Some(body_start) = header_end {
            if bytes.len() >= body_start + content_length {
                let head = std::str::from_utf8(&bytes[..body_start - 4])
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid headers"))?;
                let mut lines = head.split("\r\n");
                let mut parts = lines.next().unwrap().split_whitespace();
                let method = parts.next().unwrap().to_owned();
                let path = parts.next().unwrap().to_owned();
                let mut headers = HashMap::new();
                for line in lines {
                    let (name, value) = line.split_once(':').unwrap();
                    headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
                }
                return Ok(Request {
                    method,
                    path,
                    headers,
                    body: bytes[body_start..body_start + content_length].to_vec(),
                });
            }
        }
    }
}
fn response(
    stream: &mut TcpStream,
    status: u16,
    ctype: &str,
    body: &[u8],
    cookie: Option<&str>,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Error",
    };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\nPermissions-Policy: camera=(), microphone=(), geolocation=()\r\nContent-Security-Policy: default-src 'self'; connect-src 'self'; worker-src 'self'; style-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'\r\n",
        body.len()
    )?;
    if let Some(c) = cookie {
        write!(stream, "{c}\r\n")?
    }
    stream.write_all(b"\r\n")?;
    stream.write_all(body)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::{base64_encode, decode_hex, form};

    #[test]
    fn browser_hex_transport_round_trips_as_standard_base64() {
        let bytes = decode_hex("0001feff").unwrap();
        assert_eq!(bytes, [0, 1, 254, 255]);
        assert_eq!(base64_encode(&bytes), "AAH+/w==");
    }

    #[test]
    fn browser_hex_transport_rejects_malformed_input_without_panicking() {
        assert!(decode_hex("abc").is_none());
        assert!(decode_hex("0x").is_none());
        assert!(decode_hex("é0").is_none());
    }

    #[test]
    fn malformed_percent_escape_before_utf8_does_not_panic() {
        let fields = form("preferred=%Aé&valid=%2F".as_bytes());
        assert_eq!(fields.get("preferred").map(String::as_str), Some("%Aé"));
        assert_eq!(fields.get("valid").map(String::as_str), Some("/"));
    }
}
