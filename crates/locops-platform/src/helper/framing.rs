//! Length-prefixed binary framing for privileged IPC streams.
//!
//! Every message is framed with a 4-byte big-endian payload length header
//! followed by the UTF-8 JSON payload. A strict maximum frame size (1 MB)
//! is enforced to defend against memory exhaustion and OOM attacks.

use std::io::{ErrorKind, Read, Write};

use locops_core::domain::{PrivilegedRequest, PrivilegedResponse};

/// Maximum allowed payload size in bytes (1 Megabyte).
pub const MAX_FRAME_SIZE: usize = 1024 * 1024;

/// Encodes an arbitrary byte payload into a length-prefixed frame.
pub fn encode_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), std::io::Error> {
    if payload.len() > MAX_FRAME_SIZE {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "Payload size ({} bytes) exceeds maximum allowed frame limit ({} bytes)",
                payload.len(),
                MAX_FRAME_SIZE
            ),
        ));
    }

    let len_header = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len_header)?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

/// Decodes the next length-prefixed frame from a stream.
///
/// Returns `Ok(None)` if EOF is reached cleanly at a frame boundary.
pub fn decode_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, std::io::Error> {
    let mut len_buf = [0u8; 4];

    // Attempt to read the 4-byte header. If first byte is EOF, return Ok(None)
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "Incoming frame size ({} bytes) exceeds maximum allowed limit ({} bytes)",
                len, MAX_FRAME_SIZE
            ),
        ));
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Serializes and writes a `PrivilegedRequest` frame.
pub fn write_request<W: Write>(
    writer: &mut W,
    request: &PrivilegedRequest,
) -> Result<(), std::io::Error> {
    let json =
        serde_json::to_vec(request).map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?;
    encode_frame(writer, &json)
}

/// Reads and deserializes a `PrivilegedRequest` frame.
pub fn read_request<R: Read>(reader: &mut R) -> Result<Option<PrivilegedRequest>, std::io::Error> {
    match decode_frame(reader)? {
        Some(bytes) => {
            let req: PrivilegedRequest = serde_json::from_slice(&bytes)
                .map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?;
            Ok(Some(req))
        }
        None => Ok(None),
    }
}

/// Serializes and writes a `PrivilegedResponse` frame.
pub fn write_response<W: Write>(
    writer: &mut W,
    response: &PrivilegedResponse,
) -> Result<(), std::io::Error> {
    let json =
        serde_json::to_vec(response).map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?;
    encode_frame(writer, &json)
}

/// Reads and deserializes a `PrivilegedResponse` frame.
pub fn read_response<R: Read>(
    reader: &mut R,
) -> Result<Option<PrivilegedResponse>, std::io::Error> {
    match decode_frame(reader)? {
        Some(bytes) => {
            let res: PrivilegedResponse = serde_json::from_slice(&bytes)
                .map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?;
            Ok(Some(res))
        }
        None => Ok(None),
    }
}
