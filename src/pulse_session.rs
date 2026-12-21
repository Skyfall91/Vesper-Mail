//! PULSE's experimental, pinned-server secure session layer.
//! This custom protocol is not TLS and has not received an independent security audit.

use crate::{
    crypto::{Secret32, SecretVec, aes_gcm, constant_time_eq, hkdf_sha256, random_bytes, sha3_256},
    platform::{self, OpenOptionsMode},
    pqc::{mldsa, mlkem},
    protocol::{self, Frame},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Cursor, Read, Write},
    path::Path,
};

const CLIENT_HELLO_OPCODE: u16 = 0xff01;
const SERVER_HELLO_OPCODE: u16 = 0xff02;
const SECURE_RECORD_OPCODE: u16 = 0xff03;
const CLIENT_HELLO_MAGIC: &[u8; 8] = b"VPLCL001";
const SERVER_HELLO_MAGIC: &[u8; 8] = b"VPLSV001";
const IDENTITY_MAGIC: &[u8; 8] = b"VSPID001";
const IDENTITY_PATH: &str = "server.identity";
const IDENTITY_SECRET_LEN: usize = 4_896;
const IDENTITY_HEADER_LEN: usize = 12;
const KEM_PUBLIC_LEN: usize = 1_568;
const KEM_CIPHERTEXT_LEN: usize = 1_568;
const SIGNING_PUBLIC_LEN: usize = 2_592;
const SIGNATURE_LEN: usize = 4_627;
const TAG_LEN: usize = 16;
const MAX_SESSION_RECORDS: u64 = 1 << 20;
const MAX_SESSION_BYTES: u64 = 256 * 1024 * 1024;
const RECORD_FLAGS: u8 = 0x40;
const CLIENT_TO_SERVER: u8 = 0;
const SERVER_TO_CLIENT: u8 = 1;
const SIGNATURE_CONTEXT: &[u8] = b"pulse-session-v1";
const SIGNATURE_DOMAIN: &[u8] = b"Vesper PULSE server proof v1\0";
const TRANSCRIPT_DOMAIN: &[u8] = b"Vesper PULSE transcript v1\0";
const KEY_SCHEDULE_INFO: &[u8] = b"Vesper PULSE traffic keys v1\0";

pub struct ServerIdentity {
    signing: mldsa::KeyPair,
}

impl ServerIdentity {
    fn generate() -> io::Result<Self> {
        let signing = mldsa::keygen().map_err(|_| invalid("server identity generation failed"))?;
        Ok(Self { signing })
    }

    pub fn load_or_create(data_dir: &Path) -> io::Result<Self> {
        let path = data_dir.join(IDENTITY_PATH);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.is_file() || metadata.file_type().is_symlink() {
                    return Err(invalid("server identity must be a regular file"));
                }
                platform::check_private_file(&path, "server identity file must be private")?;
                Self::read(&path)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let identity = Self::generate()?;
                let mut stored = SecretVec(Vec::with_capacity(
                    IDENTITY_HEADER_LEN + IDENTITY_SECRET_LEN,
                ));
                stored.0.extend_from_slice(IDENTITY_MAGIC);
                stored
                    .0
                    .extend_from_slice(&(IDENTITY_SECRET_LEN as u32).to_be_bytes());
                stored.0.extend_from_slice(identity.signing.secret_key());
                let mut file = match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                {
                    Ok(file) => file,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        return Self::load_or_create(data_dir);
                    }
                    Err(error) => return Err(error),
                };
                if let Err(error) = file.write_all(&stored.0).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&path);
                    return Err(error);
                }
                Ok(identity)
            }
            Err(error) => Err(error),
        }
    }

    fn read(path: &Path) -> io::Result<Self> {
        let mut contents = SecretVec(Vec::new());
        File::open(path)?
            .take((IDENTITY_HEADER_LEN + IDENTITY_SECRET_LEN + 1) as u64)
            .read_to_end(&mut contents.0)?;
        if contents.0.len() != IDENTITY_HEADER_LEN + IDENTITY_SECRET_LEN
            || contents.0.get(..IDENTITY_MAGIC.len()) != Some(IDENTITY_MAGIC.as_slice())
            || u32::from_be_bytes(contents.0[8..12].try_into().unwrap()) as usize
                != IDENTITY_SECRET_LEN
        {
            return Err(invalid("server identity file is malformed"));
        }
        let signing = mldsa::KeyPair::from_secret_key(contents.0[IDENTITY_HEADER_LEN..].to_vec())
            .map_err(|_| invalid("server identity key is invalid"))?;
        Ok(Self { signing })
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        sha3_256(self.signing.public_key())
    }
}

pub struct ClientHandshake {
    kem: mlkem::KeyPair,
    hello: Frame,
}

impl ClientHandshake {
    pub fn begin() -> io::Result<(Self, Frame)> {
        let kem = mlkem::keygen(mlkem::ParameterSet::MlKem1024)
            .map_err(|_| invalid("client key agreement setup failed"))?;
        let nonce = random_bytes::<32>()?;
        let mut payload = Vec::with_capacity(8 + 2 + 32 + 2 + KEM_PUBLIC_LEN);
        payload.extend_from_slice(CLIENT_HELLO_MAGIC);
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&(KEM_PUBLIC_LEN as u16).to_be_bytes());
        payload.extend_from_slice(kem.public_key());
        let hello = Frame {
            flags: 0,
            opcode: CLIENT_HELLO_OPCODE,
            request_id: 0,
            payload,
        };
        Ok((
            Self {
                kem,
                hello: hello.clone(),
            },
            hello,
        ))
    }

    pub fn finish(
        self,
        server_hello: Frame,
        pinned_fingerprint: [u8; 32],
    ) -> io::Result<RecordLayer> {
        let response = parse_server_hello(&server_hello)?;
        let fingerprint = sha3_256(response.signing_public_key);
        if !constant_time_eq(&fingerprint, &pinned_fingerprint) {
            return Err(invalid(
                "PULSE server identity does not match the configured fingerprint",
            ));
        }
        let message = signature_message(&self.hello.payload, response.unsigned_payload);
        if !mldsa::verify(
            response.signing_public_key,
            &message,
            SIGNATURE_CONTEXT,
            response.signature,
        ) {
            return Err(invalid("PULSE server proof is invalid"));
        }
        let shared = Secret32(
            self.kem
                .decapsulate(response.kem_ciphertext)
                .map_err(|_| invalid("PULSE key agreement failed"))?,
        );
        let transcript_hash = transcript_hash(&self.hello.payload, &server_hello.payload);
        Ok(RecordLayer::client(&shared.0, transcript_hash))
    }
}

pub fn accept_client_hello(
    identity: &ServerIdentity,
    hello: &Frame,
) -> io::Result<(Frame, RecordLayer)> {
    let (_, client_public_key) = parse_client_hello(hello)?;
    let server_nonce = random_bytes::<32>()?;
    let (kem_ciphertext, shared) =
        mlkem::encapsulate(mlkem::ParameterSet::MlKem1024, client_public_key)
            .map_err(|_| invalid("PULSE key agreement failed"))?;
    let shared = Secret32(shared);
    let mut unsigned =
        Vec::with_capacity(8 + 2 + 32 + 2 + KEM_CIPHERTEXT_LEN + 2 + SIGNING_PUBLIC_LEN);
    unsigned.extend_from_slice(SERVER_HELLO_MAGIC);
    unsigned.extend_from_slice(&1u16.to_be_bytes());
    unsigned.extend_from_slice(&server_nonce);
    unsigned.extend_from_slice(&(KEM_CIPHERTEXT_LEN as u16).to_be_bytes());
    unsigned.extend_from_slice(&kem_ciphertext);
    unsigned.extend_from_slice(&(SIGNING_PUBLIC_LEN as u16).to_be_bytes());
    unsigned.extend_from_slice(identity.signing.public_key());
    let message = signature_message(&hello.payload, &unsigned);
    let signature = mldsa::sign(identity.signing.secret_key(), &message, SIGNATURE_CONTEXT)
        .map_err(|_| invalid("PULSE server proof generation failed"))?;
    if signature.len() != SIGNATURE_LEN {
        return Err(invalid("PULSE server proof has an invalid length"));
    }
    let mut payload = unsigned;
    payload.extend_from_slice(&(SIGNATURE_LEN as u16).to_be_bytes());
    payload.extend_from_slice(&signature);
    let response = Frame {
        flags: 0,
        opcode: SERVER_HELLO_OPCODE,
        request_id: hello.request_id,
        payload,
    };
    let transcript_hash = transcript_hash(&hello.payload, &response.payload);
    Ok((response, RecordLayer::server(&shared.0, transcript_hash)))
}

struct ServerHello<'a> {
    unsigned_payload: &'a [u8],
    kem_ciphertext: &'a [u8],
    signing_public_key: &'a [u8],
    signature: &'a [u8],
}

fn parse_client_hello(frame: &Frame) -> io::Result<([u8; 32], &[u8])> {
    if frame.flags != 0
        || frame.opcode != CLIENT_HELLO_OPCODE
        || frame.request_id != 0
        || frame.payload.len() != 8 + 2 + 32 + 2 + KEM_PUBLIC_LEN
        || frame.payload.get(..8) != Some(CLIENT_HELLO_MAGIC.as_slice())
        || u16::from_be_bytes(frame.payload[8..10].try_into().unwrap()) != 1
        || u16::from_be_bytes(frame.payload[42..44].try_into().unwrap()) as usize != KEM_PUBLIC_LEN
    {
        return Err(invalid("PULSE client hello is malformed"));
    }
    Ok((
        frame.payload[10..42].try_into().unwrap(),
        &frame.payload[44..],
    ))
}

fn parse_server_hello(frame: &Frame) -> io::Result<ServerHello<'_>> {
    let payload = &frame.payload;
    if frame.flags != 0
        || frame.opcode != SERVER_HELLO_OPCODE
        || frame.request_id != 0
        || payload.len()
            != 8 + 2 + 32 + 2 + KEM_CIPHERTEXT_LEN + 2 + SIGNING_PUBLIC_LEN + 2 + SIGNATURE_LEN
        || payload.get(..8) != Some(SERVER_HELLO_MAGIC.as_slice())
        || u16::from_be_bytes(payload[8..10].try_into().unwrap()) != 1
        || u16::from_be_bytes(payload[42..44].try_into().unwrap()) as usize != KEM_CIPHERTEXT_LEN
        || u16::from_be_bytes(
            payload[44 + KEM_CIPHERTEXT_LEN..46 + KEM_CIPHERTEXT_LEN]
                .try_into()
                .unwrap(),
        ) as usize
            != SIGNING_PUBLIC_LEN
    {
        return Err(invalid("PULSE server hello is malformed"));
    }
    let key_start = 46 + KEM_CIPHERTEXT_LEN;
    let sig_len_start = key_start + SIGNING_PUBLIC_LEN;
    if u16::from_be_bytes(
        payload[sig_len_start..sig_len_start + 2]
            .try_into()
            .unwrap(),
    ) as usize
        != SIGNATURE_LEN
    {
        return Err(invalid("PULSE server proof length is invalid"));
    }
    let unsigned_end = sig_len_start;
    Ok(ServerHello {
        unsigned_payload: &payload[..unsigned_end],
        kem_ciphertext: &payload[44..44 + KEM_CIPHERTEXT_LEN],
        signing_public_key: &payload[key_start..sig_len_start],
        signature: &payload[sig_len_start + 2..],
    })
}

fn signature_message(client_hello: &[u8], unsigned_server_hello: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        SIGNATURE_DOMAIN.len() + client_hello.len() + unsigned_server_hello.len(),
    );
    message.extend_from_slice(SIGNATURE_DOMAIN);
    message.extend_from_slice(client_hello);
    message.extend_from_slice(unsigned_server_hello);
    message
}

fn transcript_hash(client_hello: &[u8], server_hello: &[u8]) -> [u8; 32] {
    let mut transcript =
        Vec::with_capacity(TRANSCRIPT_DOMAIN.len() + client_hello.len() + server_hello.len());
    transcript.extend_from_slice(TRANSCRIPT_DOMAIN);
    transcript.extend_from_slice(client_hello);
    transcript.extend_from_slice(server_hello);
    sha3_256(&transcript)
}

pub struct RecordLayer {
    send_key: Secret32,
    receive_key: Secret32,
    transcript_hash: [u8; 32],
    send_direction: u8,
    receive_direction: u8,
    send_sequence: u64,
    receive_sequence: u64,
    send_bytes: u64,
    receive_bytes: u64,
}

impl RecordLayer {
    fn client(shared: &[u8; 32], transcript_hash: [u8; 32]) -> Self {
        Self::new(shared, transcript_hash, CLIENT_TO_SERVER, SERVER_TO_CLIENT)
    }
    fn server(shared: &[u8; 32], transcript_hash: [u8; 32]) -> Self {
        Self::new(shared, transcript_hash, SERVER_TO_CLIENT, CLIENT_TO_SERVER)
    }
    fn new(
        shared: &[u8; 32],
        transcript_hash: [u8; 32],
        send_direction: u8,
        receive_direction: u8,
    ) -> Self {
        let schedule =
            SecretVec(hkdf_sha256(shared, &transcript_hash, KEY_SCHEDULE_INFO, 64).unwrap());
        let mut client_to_server = [0; 32];
        let mut server_to_client = [0; 32];
        client_to_server.copy_from_slice(&schedule.0[..32]);
        server_to_client.copy_from_slice(&schedule.0[32..]);
        let (send_key, receive_key) = if send_direction == CLIENT_TO_SERVER {
            (client_to_server, server_to_client)
        } else {
            (server_to_client, client_to_server)
        };
        Self {
            send_key: Secret32(send_key),
            receive_key: Secret32(receive_key),
            transcript_hash,
            send_direction,
            receive_direction,
            send_sequence: 0,
            receive_sequence: 0,
            send_bytes: 0,
            receive_bytes: 0,
        }
    }

    pub fn seal_send(&mut self, inner: &Frame) -> io::Result<Frame> {
        if self.send_sequence >= MAX_SESSION_RECORDS {
            return Err(invalid("PULSE send record limit is exhausted"));
        }
        let mut plaintext = SecretVec(Vec::new());
        inner.write_to(&mut plaintext.0)?;
        if plaintext.0.len().saturating_add(TAG_LEN) > protocol::MAX_FRAME {
            return Err(invalid("PULSE secure record exceeds the frame size limit"));
        }
        let next_bytes = self
            .send_bytes
            .checked_add(plaintext.0.len() as u64)
            .filter(|value| *value <= MAX_SESSION_BYTES)
            .ok_or_else(|| invalid("PULSE send byte limit is exhausted"))?;
        let sequence = self.send_sequence;
        let payload_len = plaintext.0.len() + TAG_LEN;
        let aad = record_aad(
            &self.transcript_hash,
            self.send_direction,
            sequence,
            payload_len,
        );
        let sealed = aes_gcm::encrypt(
            &self.send_key.0,
            &sequence_nonce(sequence),
            &aad,
            &plaintext.0,
        );
        let mut payload = sealed.ciphertext;
        payload.extend_from_slice(&sealed.tag);
        self.send_sequence += 1;
        self.send_bytes = next_bytes;
        Ok(Frame {
            flags: RECORD_FLAGS,
            opcode: SECURE_RECORD_OPCODE,
            request_id: sequence,
            payload,
        })
    }

    pub fn open_receive(&mut self, outer: Frame) -> io::Result<Frame> {
        if self.receive_sequence >= MAX_SESSION_RECORDS
            || outer.flags != RECORD_FLAGS
            || outer.opcode != SECURE_RECORD_OPCODE
            || outer.request_id != self.receive_sequence
            || outer.payload.len() < TAG_LEN
            || outer.payload.len() > protocol::MAX_FRAME
        {
            return Err(invalid(
                "PULSE secure record is out of sequence or malformed",
            ));
        }
        let next_bytes = self
            .receive_bytes
            .checked_add(outer.payload.len() as u64 - TAG_LEN as u64)
            .filter(|value| *value <= MAX_SESSION_BYTES)
            .ok_or_else(|| invalid("PULSE receive byte limit is exhausted"))?;
        let sequence = self.receive_sequence;
        let aad = record_aad(
            &self.transcript_hash,
            self.receive_direction,
            sequence,
            outer.payload.len(),
        );
        let split = outer.payload.len() - TAG_LEN;
        let tag: [u8; TAG_LEN] = outer.payload[split..].try_into().unwrap();
        let plaintext = aes_gcm::decrypt(
            &self.receive_key.0,
            &sequence_nonce(sequence),
            &aad,
            &outer.payload[..split],
            &tag,
        )
        .ok_or_else(|| invalid("PULSE secure record authentication failed"))?;
        let plaintext = SecretVec(plaintext);
        let mut cursor = Cursor::new(&plaintext.0);
        let inner = Frame::read_from(&mut cursor)?;
        if cursor.position() != plaintext.0.len() as u64 {
            return Err(invalid("PULSE secure record contains trailing bytes"));
        }
        self.receive_sequence += 1;
        self.receive_bytes = next_bytes;
        Ok(inner)
    }
}

fn sequence_nonce(sequence: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

fn record_aad(
    transcript_hash: &[u8; 32],
    direction: u8,
    sequence: u64,
    payload_len: usize,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(20 + 1 + 32);
    aad.extend_from_slice(b"PLS1");
    aad.push(1);
    aad.push(RECORD_FLAGS);
    aad.extend_from_slice(&SECURE_RECORD_OPCODE.to_be_bytes());
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad.extend_from_slice(&(payload_len as u32).to_be_bytes());
    aad.push(direction);
    aad.extend_from_slice(transcript_hash);
    aad
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::{ClientHandshake, RecordLayer, ServerIdentity, accept_client_hello};
    use crate::{crypto::hex, protocol::Frame};
    use std::{
        fs, io,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let salt = crate::crypto::hex(&crate::crypto::random_bytes::<8>().unwrap());
        let path = std::env::temp_dir().join(format!(
            "vesper-pulse-session-{label}-{}-{id}-{salt}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    fn pair() -> (RecordLayer, RecordLayer) {
        let server = ServerIdentity::generate().unwrap();
        let (client, hello) = ClientHandshake::begin().unwrap();
        let pin = server.fingerprint();
        let (server_hello, server_session) = accept_client_hello(&server, &hello).unwrap();
        let client_session = client.finish(server_hello, pin).unwrap();
        (client_session, server_session)
    }

    #[test]
    fn pinned_handshake_exchanges_authenticated_records_both_ways() {
        let (mut client, mut server) = pair();
        let command = Frame {
            flags: 0,
            opcode: 10,
            request_id: 7,
            payload: b"list".to_vec(),
        };
        let wire = client.seal_send(&command).unwrap();
        let opened = server.open_receive(wire).unwrap();
        assert_eq!(opened, command);

        let reply = Frame {
            flags: 0x80,
            opcode: 10,
            request_id: 7,
            payload: b"ok".to_vec(),
        };
        let wire = server.seal_send(&reply).unwrap();
        assert_eq!(client.open_receive(wire).unwrap(), reply);
    }

    #[test]
    fn handshake_messages_have_one_canonical_versioned_shape() {
        let server = ServerIdentity::generate().unwrap();
        let (client, hello) = ClientHandshake::begin().unwrap();
        assert_eq!(hello.opcode, super::CLIENT_HELLO_OPCODE);
        assert_eq!(hello.payload.len(), 1_612);
        assert_eq!(&hello.payload[..8], b"VPLCL001");
        let (server_hello, _) = accept_client_hello(&server, &hello).unwrap();
        assert_eq!(server_hello.opcode, super::SERVER_HELLO_OPCODE);
        assert_eq!(server_hello.payload.len(), 8_835);
        assert_eq!(&server_hello.payload[..8], b"VPLSV001");
        assert!(client.finish(server_hello, server.fingerprint()).is_ok());
    }

    #[test]
    fn handshake_rejects_wrong_identity_pin_and_modified_signature() {
        let server = ServerIdentity::generate().unwrap();
        let (client, hello) = ClientHandshake::begin().unwrap();
        let (response, _session) = accept_client_hello(&server, &hello).unwrap();
        assert!(client.finish(response.clone(), [0u8; 32]).is_err());

        let (client, hello) = ClientHandshake::begin().unwrap();
        let (mut response, _session) = accept_client_hello(&server, &hello).unwrap();
        *response.payload.last_mut().unwrap() ^= 1;
        assert!(client.finish(response, server.fingerprint()).is_err());
    }

    #[test]
    fn records_reject_replay_tampering_and_wrong_direction() {
        let (mut client, mut server) = pair();
        let message = Frame {
            flags: 0,
            opcode: 10,
            request_id: 1,
            payload: b"payload".to_vec(),
        };
        let wire = client.seal_send(&message).unwrap();
        assert!(client.open_receive(wire.clone()).is_err());
        let mut damaged = wire.clone();
        *damaged.payload.last_mut().unwrap() ^= 1;
        assert!(server.open_receive(damaged).is_err());
        let mut damaged_header = wire.clone();
        damaged_header.flags ^= 1;
        assert!(server.open_receive(damaged_header).is_err());
        let mut out_of_order = wire.clone();
        out_of_order.request_id += 1;
        assert!(server.open_receive(out_of_order).is_err());
        assert_eq!(server.open_receive(wire.clone()).unwrap(), message);
        assert!(server.open_receive(wire).is_err());
    }

    #[test]
    fn session_usage_is_bounded_before_nonce_or_byte_limit_overflow() {
        let (mut client, mut server) = pair();
        let message = Frame {
            flags: 0,
            opcode: 10,
            request_id: 1,
            payload: b"payload".to_vec(),
        };
        client.send_sequence = super::MAX_SESSION_RECORDS;
        assert!(client.seal_send(&message).is_err());

        client.send_sequence = 0;
        client.send_bytes = super::MAX_SESSION_BYTES;
        assert!(client.seal_send(&message).is_err());

        client.send_bytes = 0;
        let wire = client.seal_send(&message).unwrap();
        server.receive_bytes = super::MAX_SESSION_BYTES;
        assert!(server.open_receive(wire).is_err());
    }

    #[test]
    fn server_identity_survives_restart_and_is_private() {
        let root = temp_dir("identity");
        let first = ServerIdentity::load_or_create(&root).unwrap();
        let fingerprint = first.fingerprint();
        drop(first);
        let second = ServerIdentity::load_or_create(&root).unwrap();
        assert_eq!(second.fingerprint(), fingerprint);
        assert_eq!(fs::read(root.join("server.identity")).unwrap().len(), 4_908);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(root.join("server.identity"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn corrupted_server_identity_is_not_silently_replaced() {
        let root = temp_dir("corrupt");
        let path = root.join("server.identity");
        fs::write(&path, b"corrupt").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let error = ServerIdentity::load_or_create(&root).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(hex(&fs::read(path).unwrap()), hex(b"corrupt"));
        fs::remove_dir_all(root).unwrap();
    }
}
