//! PULSE v1: the service's original framed client/server protocol.
//! The browser API is an adapter; this wire format is the native service interface.

use std::io::{self, Read, Write};

pub const HEADER_LEN: usize = 20;
pub const MAX_FRAME: usize = 8 * 1024 * 1024;
const MAGIC: &[u8; 4] = b"PLS1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Frame {
    pub flags: u8,
    pub opcode: u16,
    pub request_id: u64,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn read_from(reader: &mut impl Read) -> io::Result<Self> {
        let mut header = [0; HEADER_LEN];
        reader.read_exact(&mut header)?;
        if &header[..4] != MAGIC || header[4] != 1 {
            return Err(invalid("unsupported PULSE frame"));
        }
        let len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
        if len > MAX_FRAME {
            return Err(invalid("PULSE frame exceeds size limit"));
        }
        let mut payload = vec![0; len];
        reader.read_exact(&mut payload)?;
        Ok(Self {
            flags: header[5],
            opcode: u16::from_be_bytes(header[6..8].try_into().unwrap()),
            request_id: u64::from_be_bytes(header[8..16].try_into().unwrap()),
            payload,
        })
    }
    pub fn write_to(&self, writer: &mut impl Write) -> io::Result<()> {
        if self.payload.len() > MAX_FRAME {
            return Err(invalid("PULSE frame exceeds size limit"));
        }
        writer.write_all(MAGIC)?;
        writer.write_all(&[1, self.flags])?;
        writer.write_all(&self.opcode.to_be_bytes())?;
        writer.write_all(&self.request_id.to_be_bytes())?;
        writer.write_all(&(self.payload.len() as u32).to_be_bytes())?;
        writer.write_all(&self.payload)?;
        writer.flush()
    }
}

pub fn response(request: &Frame, status: u16, payload: &[u8]) -> Frame {
    let mut body = Vec::with_capacity(2 + payload.len());
    body.extend_from_slice(&status.to_be_bytes());
    body.extend_from_slice(payload);
    Frame {
        flags: 0x80,
        opcode: request.opcode,
        request_id: request.request_id,
        payload: body,
    }
}

pub fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_round_trip_preserves_fields() {
        let original = Frame {
            flags: 0,
            opcode: 12,
            request_id: 0x1020_3040_5060_7080,
            payload: b"payload".to_vec(),
        };
        let mut bytes = Vec::new();
        original.write_to(&mut bytes).unwrap();
        assert_eq!(Frame::read_from(&mut bytes.as_slice()).unwrap(), original);
    }
    #[test]
    fn invalid_version_and_oversized_frame_are_rejected() {
        let mut bytes = vec![0; HEADER_LEN];
        bytes[..4].copy_from_slice(MAGIC);
        bytes[4] = 2;
        assert!(Frame::read_from(&mut bytes.as_slice()).is_err());
        bytes[4] = 1;
        bytes[16..20].copy_from_slice(&((MAX_FRAME as u32) + 1).to_be_bytes());
        assert!(Frame::read_from(&mut bytes.as_slice()).is_err());
    }
}
