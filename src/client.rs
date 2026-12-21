//! Small command-line client for Vesper Mail key bundles and Vesper Veil messages.

use std::{
    fs, io,
    net::{TcpStream, ToSocketAddrs},
    path::Path,
    time::Duration,
};

use crate::{
    crypto::{SecretVec, constant_time_eq, hex, random_bytes, unhex},
    protocol::Frame,
    vault::{self, PublicContact},
    veil,
};

const MAX_FILE_BYTES: usize = 20 * 1024 * 1024;

pub fn run(args: &[String], data_dir: &Path) -> io::Result<bool> {
    let Some(command) = args.first().map(String::as_str) else {
        return Ok(false);
    };
    match command {
        "backup" => {
            if args.len() != 2 {
                return Err(usage("backup <archive-file>"));
            }
            let passphrase = SecretVec(vault::read_passphrase(
                "Backup passphrase (16 to 128 bytes): ",
            )?);
            let confirmation = SecretVec(vault::read_passphrase("Repeat backup passphrase: ")?);
            if !constant_time_eq(&passphrase.0, &confirmation.0) {
                return Err(input_error("backup passphrases do not match"));
            }
            crate::backup::create(data_dir, Path::new(&args[1]), &passphrase.0)?;
            println!("Encrypted backup created: {}", args[1]);
        }
        "restore" => {
            if args.len() != 3 {
                return Err(usage("restore <archive-file> <new-data-directory>"));
            }
            let passphrase = SecretVec(vault::read_passphrase("Backup passphrase: ")?);
            crate::backup::restore(Path::new(&args[1]), Path::new(&args[2]), &passphrase.0)?;
            println!("Mail data restored to a new directory: {}", args[2]);
        }
        "server-fingerprint" => {
            if args.len() != 1 {
                return Err(usage("server-fingerprint"));
            }
            let identity = crate::pulse_session::ServerIdentity::load_or_create(data_dir)?;
            println!(
                "PULSE server fingerprint (SHA3-256): {}",
                hex(&identity.fingerprint())
            );
            println!(
                "Verify this value through a separate trusted channel before configuring a client pin."
            );
        }
        "pulse-list" => {
            if !(4..=5).contains(&args.len()) {
                return Err(usage(
                    "pulse-list <server:port> <fingerprint-hex> <account> [INBOX|Sent]",
                ));
            }
            let folder = args.get(4).map(String::as_str).unwrap_or("INBOX");
            if !matches!(folder, "INBOX" | "Sent") {
                return Err(input_error("folder must be INBOX or Sent"));
            }
            let mut connection = pulse_client(&args[1], &args[2], &args[3])?;
            pulse_list(&mut connection, &args[3], folder)?;
        }
        "pulse-fetch" => {
            if args.len() != 7 {
                return Err(usage(
                    "pulse-fetch <server:port> <fingerprint-hex> <account> <INBOX|Sent> <uid> <output.eml>",
                ));
            }
            let folder = parse_folder(&args[4])?;
            let uid = parse_uid(&args[5])?;
            let mut connection = pulse_client(&args[1], &args[2], &args[3])?;
            pulse_fetch(&mut connection, &args[3], folder, uid, Path::new(&args[6]))?;
        }
        "pulse-send" => {
            if args.len() != 6 {
                return Err(usage(
                    "pulse-send <server:port> <fingerprint-hex> <account> <recipient.vcontact> <sealed-message.eml>",
                ));
            }
            let mut connection = pulse_client(&args[1], &args[2], &args[3])?;
            pulse_send(
                &mut connection,
                &args[3],
                Path::new(&args[4]),
                Path::new(&args[5]),
            )?;
        }
        "pulse-seen" | "pulse-delete" => {
            if args.len() != 6 {
                return Err(usage(
                    "pulse-seen|pulse-delete <server:port> <fingerprint-hex> <account> <INBOX|Sent> <uid>",
                ));
            }
            let folder = parse_folder(&args[4])?;
            let uid = parse_uid(&args[5])?;
            let mut connection = pulse_client(&args[1], &args[2], &args[3])?;
            let mut payload = vec![u8::from(folder == "Sent")];
            payload.extend_from_slice(&uid.to_be_bytes());
            let opcode = if command == "pulse-seen" { 13 } else { 14 };
            connection.request(opcode, &payload)?;
            println!("Message {uid} updated in {folder}.");
        }
        "keygen" => {
            if args.len() != 2 {
                return Err(usage("keygen <email-address>"));
            }
            let mut password = SecretVec(vault::read_passphrase(
                "New vault passphrase (at least 16 bytes): ",
            )?);
            let confirmation = SecretVec(vault::read_passphrase("Repeat vault passphrase: ")?);
            if password.0.len() < 16 {
                return Err(input_error(
                    "vault passphrase must contain at least 16 bytes",
                ));
            }
            if !constant_time_eq(&password.0, &confirmation.0) {
                return Err(input_error("passphrases do not match"));
            }
            let path = vault::create_vault(data_dir, &args[1], std::mem::take(&mut password.0))?;
            println!("Vesper Mail key created: {}", path.display());
            println!(
                "Export your public contact with `export-key`. Confirm its fingerprint through a second channel."
            );
        }
        "export-key" => {
            if args.len() != 3 {
                return Err(usage("export-key <vault> <contact-file>"));
            }
            let mut password = SecretVec(vault::read_passphrase("Vault passphrase: ")?);
            let keys = vault::load_vault(Path::new(&args[1]), std::mem::take(&mut password.0))?;
            let path = Path::new(&args[2]);
            vault::export_contact(path, &keys)?;
            let contact = vault::read_contact(path)?;
            println!("Public contact written: {}", path.display());
            println!(
                "Contact fingerprint: {}",
                hex(&contact.bundle_fingerprint())
            );
            println!("Sender fingerprint: {}", hex(&contact.sender_fingerprint()));
            println!(
                "Recipient fingerprint: {}",
                hex(&contact.recipient_fingerprint())
            );
        }
        "inspect" => {
            if args.len() != 2 {
                return Err(usage("inspect <message-file>"));
            }
            let raw = read_limited(Path::new(&args[1]))?;
            let envelope = veil::from_mime(
                std::str::from_utf8(&raw).map_err(|_| input_error("message file is not UTF-8"))?,
            )
            .map_err(|e| input_error(&e.to_string()))?;
            let sender = veil::inspect(&envelope).map_err(|e| input_error(&e.to_string()))?;
            println!("Vesper Veil signature valid. Sender: {}", sender.identity);
            println!("Fingerprint: {}", hex(&sender.fingerprint));
            println!(
                "An included key does not prove identity. Compare against a contact fingerprint received independently before opening."
            );
        }
        "seal" => {
            if args.len() != 5 {
                return Err(usage(
                    "seal <your-vault> <recipient.vcontact> <inner-message.eml> <output.eml>",
                ));
            }
            let mut password = SecretVec(vault::read_passphrase("Your vault passphrase: ")?);
            let sender = vault::load_vault(Path::new(&args[1]), std::mem::take(&mut password.0))?;
            let recipient = vault::read_contact(Path::new(&args[2]))?;
            let plaintext = read_limited(Path::new(&args[3]))?;
            let envelope = veil::seal(
                &sender.identity,
                sender.signing.public_key(),
                sender.signing.secret_key(),
                &[recipient.kem_public_key.as_slice()],
                &plaintext,
            )
            .map_err(|e| input_error(&e.to_string()))?;
            let mime = veil::to_mime(&envelope);
            let domain = sender
                .identity
                .rsplit_once('@')
                .map(|(_, domain)| domain)
                .unwrap_or("invalid.local");
            let message_id =
                hex(&random_bytes::<16>()
                    .map_err(|_| input_error("OS random source unavailable"))?);
            let outer = format!(
                "From: {}\r\nTo: {}\r\nDate: {}\r\nMessage-ID: <{}@{}>\r\nSubject: [Vesper Veil encrypted]\r\nMIME-Version: 1.0\r\n{}",
                sender.identity,
                recipient.identity,
                rfc5322_date_now(),
                message_id,
                domain,
                mime
            );
            if outer.len() > MAX_FILE_BYTES {
                return Err(input_error("sealed message exceeds 20 MiB"));
            }
            vault::write_new_private(Path::new(&args[4]), outer.as_bytes())?;
            println!("Sealed message written: {}", args[4]);
            println!(
                "Only the generic subject is visible; put the real subject in the encrypted inner message."
            );
        }
        "open" => {
            if args.len() != 5 {
                return Err(usage(
                    "open <your-vault> <sender.vcontact> <message.eml> <output.eml>",
                ));
            }
            let mut password = SecretVec(vault::read_passphrase("Your vault passphrase: ")?);
            let recipient =
                vault::load_vault(Path::new(&args[1]), std::mem::take(&mut password.0))?;
            let sender_contact: PublicContact = vault::read_contact(Path::new(&args[2]))?;
            let raw = read_limited(Path::new(&args[3]))?;
            let envelope = veil::from_mime(
                std::str::from_utf8(&raw).map_err(|_| input_error("message file is not UTF-8"))?,
            )
            .map_err(|e| input_error(&e.to_string()))?;
            let expected = sender_contact.sender_fingerprint();
            let opened = veil::open(&envelope, &expected, &recipient.kem)
                .map_err(|e| input_error(&e.to_string()))?;
            if opened.sender.identity != sender_contact.identity {
                return Err(input_error(
                    "signed sender identity does not match the confirmed contact",
                ));
            }
            vault::write_new_private(Path::new(&args[4]), &opened.plaintext)?;
            println!(
                "Verified and opened message from {}: {}",
                opened.sender.identity, args[4]
            );
        }
        "help" | "--help" | "-h" => {
            println!(
                "Vesper Mail commands:\n  setup\n  add-user\n  server-fingerprint\n  pulse-list <server:port> <fingerprint-hex> <account> [INBOX|Sent]\n  pulse-fetch <server:port> <fingerprint-hex> <account> <INBOX|Sent> <uid> <output.eml>\n  pulse-send <server:port> <fingerprint-hex> <account> <recipient.vcontact> <sealed-message.eml>\n  pulse-seen|pulse-delete <server:port> <fingerprint-hex> <account> <INBOX|Sent> <uid>\n  backup <archive-file>\n  restore <archive-file> <new-data-directory>\n  keygen <email-address>\n  export-key <vault> <contact-file>\n  inspect <message-file>\n  seal <your-vault> <recipient.vcontact> <inner-message.eml> <output.eml>\n  open <your-vault> <sender.vcontact> <message.eml> <output.eml>\n\nWith no command, the local PULSE service and browser app start."
            );
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn read_limited(path: &Path) -> io::Result<Vec<u8>> {
    let metadata = fs::metadata(path)?;
    if metadata.len() as usize > MAX_FILE_BYTES {
        return Err(input_error("file exceeds 20 MiB"));
    }
    fs::read(path)
}

struct AuthenticatedPulse {
    stream: TcpStream,
    secure: crate::pulse_session::RecordLayer,
    next_request_id: u64,
}

impl AuthenticatedPulse {
    fn request(&mut self, opcode: u16, payload: &[u8]) -> io::Result<Vec<u8>> {
        let request_id = self.next_request_id;
        self.next_request_id = self
            .next_request_id
            .checked_add(1)
            .ok_or_else(|| input_error("PULSE request identifier is exhausted"))?;
        pulse_request(
            &mut self.stream,
            &mut self.secure,
            opcode,
            request_id,
            payload,
        )
    }
}

fn pulse_client(address: &str, fingerprint: &str, account: &str) -> io::Result<AuthenticatedPulse> {
    if account.is_empty() || account.len() > 320 {
        return Err(input_error("account address must contain 1 to 320 bytes"));
    }
    let password = SecretVec(vault::read_passphrase("Account password: ")?);
    if !(12..=128).contains(&password.0.len()) {
        return Err(input_error("account password must contain 12 to 128 bytes"));
    }
    let password = std::str::from_utf8(&password.0)
        .map_err(|_| input_error("account password must be valid UTF-8"))?;
    let pin = unhex(fingerprint).ok_or_else(|| input_error("fingerprint must be hexadecimal"))?;
    let pin: [u8; 32] = pin
        .try_into()
        .map_err(|_| input_error("fingerprint must contain exactly 64 hexadecimal characters"))?;
    let mut stream = connect_with_timeout(address)?;
    let (handshake, hello) = crate::pulse_session::ClientHandshake::begin()?;
    hello.write_to(&mut stream)?;
    let server_hello = Frame::read_from(&mut stream)?;
    let mut secure = handshake.finish(server_hello, pin)?;
    let auth = encode_string_fields(&[account, password])?;
    pulse_request(&mut stream, &mut secure, 1, 1, &auth)?;
    Ok(AuthenticatedPulse {
        stream,
        secure,
        next_request_id: 2,
    })
}

fn pulse_list(connection: &mut AuthenticatedPulse, account: &str, folder: &str) -> io::Result<()> {
    let list = connection.request(10, folder.as_bytes())?;
    if list.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PULSE mailbox response is truncated",
        ));
    }
    let count = u32::from_be_bytes(list[..4].try_into().unwrap()) as usize;
    let expected_len = 4usize
        .checked_add(count.checked_mul(9).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "PULSE mailbox list is too large",
            )
        })?)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "PULSE mailbox list is too large",
            )
        })?;
    if count > crate::protocol::MAX_FRAME / 9 || list.len() != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PULSE mailbox response has invalid entries",
        ));
    }
    println!("{folder} for {account}: {count} message(s)");
    for row in list[4..].chunks_exact(9) {
        let uid = u64::from_be_bytes(row[..8].try_into().unwrap());
        let state = match row[8] {
            0 => "unread",
            1 => "read",
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PULSE read flag is invalid",
                ));
            }
        };
        println!("{uid}\t{state}");
    }
    Ok(())
}

fn pulse_fetch(
    connection: &mut AuthenticatedPulse,
    account: &str,
    folder: &str,
    uid: u64,
    output: &Path,
) -> io::Result<()> {
    let mut payload = vec![u8::from(folder == "Sent")];
    payload.extend_from_slice(&uid.to_be_bytes());
    let raw = connection.request(11, &payload)?;
    let raw_text = std::str::from_utf8(&raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "stored message is not UTF-8"))?;
    let (headers, _) = raw_text.split_once("\r\n\r\n").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "stored message headers are malformed",
        )
    })?;
    let mut from = None;
    let mut to = None;
    let mut subject = None;
    for line in headers.split("\r\n") {
        if line.starts_with([' ', '\t']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stored message contains folded headers",
            ));
        }
        if let Some((name, value)) = line.split_once(':') {
            let slot = if name.eq_ignore_ascii_case("from") {
                &mut from
            } else if name.eq_ignore_ascii_case("to") {
                &mut to
            } else if name.eq_ignore_ascii_case("subject") {
                &mut subject
            } else {
                continue;
            };
            if slot.replace(value.trim().to_owned()).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stored message contains duplicate routing headers",
                ));
            }
        }
    }
    let envelope = veil::from_mime(raw_text).map_err(|error| input_error(&error.to_string()))?;
    let signed_sender =
        veil::inspect(&envelope).map_err(|error| input_error(&error.to_string()))?;
    let mailbox_header = if folder == "INBOX" {
        to.as_deref()
    } else {
        from.as_deref()
    };
    if !from
        .as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case(&signed_sender.identity))
        || !mailbox_header.is_some_and(|value| value.eq_ignore_ascii_case(account))
        || subject.as_deref() != Some("Encrypted message")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stored routing headers do not match the signed message or mailbox",
        ));
    }
    vault::write_new_private(output, &raw)?;
    println!(
        "Saved message {uid} from {} to {}. Confirm the sender fingerprint before opening it.",
        signed_sender.identity,
        output.display()
    );
    println!("Sender fingerprint: {}", hex(&signed_sender.fingerprint));
    Ok(())
}

fn pulse_send(
    connection: &mut AuthenticatedPulse,
    account: &str,
    recipient_path: &Path,
    sealed_path: &Path,
) -> io::Result<()> {
    let recipient = vault::read_contact(recipient_path)?;
    let raw = read_limited(sealed_path)?;
    let mime = std::str::from_utf8(&raw).map_err(|_| input_error("sealed message is not UTF-8"))?;
    let envelope = veil::from_mime(mime).map_err(|error| input_error(&error.to_string()))?;
    let sender = veil::inspect(&envelope).map_err(|error| input_error(&error.to_string()))?;
    if !sender.identity.eq_ignore_ascii_case(account) {
        return Err(input_error(
            "signed message sender does not match the authenticated account",
        ));
    }
    let recipients =
        veil::recipient_fingerprints(&envelope).map_err(|error| input_error(&error.to_string()))?;
    if !recipients.contains(&recipient.recipient_fingerprint()) {
        return Err(input_error(
            "sealed message does not include the selected recipient key",
        ));
    }
    let encoded = veil::to_mime(&envelope);
    let body = encoded
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.trim())
        .ok_or_else(|| input_error("could not encode the sealed message"))?;
    if body.len() > 5 * 1024 * 1024 {
        return Err(input_error("sealed message exceeds the PULSE 5 MiB limit"));
    }
    let payload =
        encode_u32_string_fields(&[recipient.identity.as_str(), "Encrypted message", body])?;
    connection.request(15, &payload)?;
    println!("Encrypted message sent to {}.", recipient.identity);
    Ok(())
}

fn parse_folder(value: &str) -> io::Result<&'static str> {
    match value {
        "INBOX" => Ok("INBOX"),
        "Sent" => Ok("Sent"),
        _ => Err(input_error("folder must be INBOX or Sent")),
    }
}

fn parse_uid(value: &str) -> io::Result<u64> {
    value
        .parse::<u64>()
        .ok()
        .filter(|uid| *uid > 0)
        .ok_or_else(|| input_error("message uid must be a positive integer"))
}

fn connect_with_timeout(address: &str) -> io::Result<TcpStream> {
    let mut last_error = None;
    for socket in address.to_socket_addrs()? {
        match TcpStream::connect_timeout(&socket, Duration::from_secs(10)) {
            Ok(stream) => {
                stream.set_read_timeout(Some(Duration::from_secs(30)))?;
                stream.set_write_timeout(Some(Duration::from_secs(30)))?;
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| input_error("server address did not resolve")))
}

fn encode_string_fields(fields: &[&str]) -> io::Result<Vec<u8>> {
    let mut encoded = Vec::new();
    for field in fields {
        let length =
            u16::try_from(field.len()).map_err(|_| input_error("PULSE field is too long"))?;
        encoded.extend_from_slice(&length.to_be_bytes());
        encoded.extend_from_slice(field.as_bytes());
    }
    Ok(encoded)
}

fn encode_u32_string_fields(fields: &[&str]) -> io::Result<Vec<u8>> {
    let mut encoded = Vec::new();
    for field in fields {
        let length =
            u32::try_from(field.len()).map_err(|_| input_error("PULSE field is too long"))?;
        encoded.extend_from_slice(&length.to_be_bytes());
        encoded.extend_from_slice(field.as_bytes());
    }
    Ok(encoded)
}

fn pulse_request(
    stream: &mut TcpStream,
    secure: &mut crate::pulse_session::RecordLayer,
    opcode: u16,
    request_id: u64,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let request = Frame {
        flags: 0,
        opcode,
        request_id,
        payload: payload.to_vec(),
    };
    secure.seal_send(&request)?.write_to(stream)?;
    let outer = Frame::read_from(stream)?;
    let response = secure.open_receive(outer)?;
    if response.flags != 0x80 || response.opcode != opcode || response.request_id != request_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PULSE response does not match the request",
        ));
    }
    if response.payload.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PULSE response has no status code",
        ));
    }
    let status = u16::from_be_bytes(response.payload[..2].try_into().unwrap());
    if !(200..300).contains(&status) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("PULSE request failed with status {status}"),
        ));
    }
    Ok(response.payload[2..].to_vec())
}

pub(crate) fn rfc5322_date_now() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (seconds / 86_400) as i64;
    let day_seconds = seconds % 86_400;
    let hour = day_seconds / 3_600;
    let minute = (day_seconds % 3_600) / 60;
    let second = day_seconds % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);

    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let weekday = (days + 4).rem_euclid(7) as usize;
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} +0000",
        WEEKDAYS[weekday],
        day,
        MONTHS[(month - 1) as usize],
        year,
        hour,
        minute,
        second
    )
}

fn usage(message: &str) -> io::Error {
    input_error(&format!("Usage: vesper-mail {message}"))
}
fn input_error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::{encode_string_fields, encode_u32_string_fields, parse_folder, parse_uid};

    #[test]
    fn pulse_command_fields_use_their_declared_big_endian_widths() {
        assert_eq!(
            encode_string_fields(&["a", "bc"]).unwrap(),
            [0, 1, b'a', 0, 2, b'b', b'c']
        );
        assert_eq!(
            encode_u32_string_fields(&["a"]).unwrap(),
            [0, 0, 0, 1, b'a']
        );
    }

    #[test]
    fn pulse_cli_rejects_unknown_folder_and_nonpositive_uid() {
        assert_eq!(parse_folder("INBOX").unwrap(), "INBOX");
        assert_eq!(parse_folder("Sent").unwrap(), "Sent");
        assert!(parse_folder("Trash").is_err());
        assert_eq!(parse_uid("17").unwrap(), 17);
        assert!(parse_uid("0").is_err());
        assert!(parse_uid("1/../2").is_err());
    }
}
