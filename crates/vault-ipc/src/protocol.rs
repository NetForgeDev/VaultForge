use std::io::{Read, Write};
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{IpcError, IpcResult};

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcRequest {
    /// Sent by secondary shell-launched instances to batch multi-selected items.
    EnqueuePaths { paths: Vec<PathBuf> },
    /// Checks whether the background Auto-Lock agent is running.
    AgentPing,
    /// Signals the Auto-Lock agent to reload database state from disk.
    AgentReload,
    /// Requests the Auto-Lock agent to exit cleanly.
    AgentShutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcResponse {
    Ok,
    Pong { version: String },
    Error { message: String },
}

pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> IpcResult<()> {
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge);
    }
    let len = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge)?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> IpcResult<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge);
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(serde_json::from_slice(&payload)?)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn frame_round_trip() -> IpcResult<()> {
        let req = IpcRequest::EnqueuePaths {
            paths: vec![PathBuf::from("a.txt"), PathBuf::from("folder/b.bin")],
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &req)?;
        let decoded: IpcRequest = read_frame(&mut Cursor::new(buf))?;
        assert_eq!(decoded, req);
        Ok(())
    }

    #[test]
    fn rejects_oversized_or_zero_frame() {
        let zero = 0u32.to_le_bytes();
        assert!(matches!(
            read_frame::<_, IpcResponse>(&mut Cursor::new(zero)),
            Err(IpcError::FrameTooLarge)
        ));

        let huge = ((MAX_FRAME_BYTES as u32) + 1).to_le_bytes();
        assert!(matches!(
            read_frame::<_, IpcResponse>(&mut Cursor::new(huge)),
            Err(IpcError::FrameTooLarge)
        ));
    }
}
