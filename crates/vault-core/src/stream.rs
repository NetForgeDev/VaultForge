use std::io::{self, Read, Write};

use zeroize::Zeroizing;

use crate::crypto::{KEY_LEN, decrypt_bytes, derive_chunk_nonce, encrypt_bytes};
use crate::error::{VaultError, VaultResult};

pub(crate) const TAG_LEN: usize = 16;

pub(crate) fn chunk_aad(index: u32, is_final: bool) -> [u8; 5] {
    let mut aad = [0u8; 5];
    aad[..4].copy_from_slice(&index.to_le_bytes());
    aad[4] = u8::from(is_final);
    aad
}

pub(crate) struct ChunkedEncryptWriter<W: Write> {
    inner: W,
    dek: Zeroizing<[u8; KEY_LEN]>,
    prefix: [u8; 8],
    chunk_size: usize,
    chunk_index: u32,
    buf: Vec<u8>,
}

impl<W: Write> ChunkedEncryptWriter<W> {
    pub(crate) fn new(inner: W, dek: &[u8; KEY_LEN], prefix: [u8; 8], chunk_size: usize) -> Self {
        Self {
            inner,
            dek: Zeroizing::new(*dek),
            prefix,
            chunk_size,
            chunk_index: 0,
            buf: Vec::with_capacity(chunk_size),
        }
    }

    fn flush_chunk(&mut self, len: usize, is_final: bool) -> VaultResult<()> {
        let nonce = derive_chunk_nonce(&self.prefix, self.chunk_index);
        let ct = encrypt_bytes(
            &self.dek,
            &nonce,
            &self.buf[..len],
            &chunk_aad(self.chunk_index, is_final),
        )?;
        let ct_len = u32::try_from(ct.len()).map_err(|_| VaultError::InvalidFormat)?;
        self.inner.write_all(&ct_len.to_le_bytes())?;
        self.inner.write_all(&[u8::from(is_final)])?;
        self.inner.write_all(&ct)?;
        self.buf.drain(..len);
        self.chunk_index = self
            .chunk_index
            .checked_add(1)
            .ok_or(VaultError::ChunkCounterOverflow)?;
        Ok(())
    }

    pub(crate) fn finish(mut self) -> VaultResult<W> {
        // Keep one final authenticated frame even for 0-byte payloads.
        while self.buf.len() > self.chunk_size {
            self.flush_chunk(self.chunk_size, false)?;
        }
        let remaining = self.buf.len();
        self.flush_chunk(remaining, true)?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for ChunkedEncryptWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        // Strictly greater than chunk_size so the last frame is emitted with is_final = true.
        while self.buf.len() > self.chunk_size {
            self.flush_chunk(self.chunk_size, false)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub(crate) struct ChunkedDecryptReader<R: Read> {
    inner: R,
    dek: Zeroizing<[u8; KEY_LEN]>,
    prefix: [u8; 8],
    max_ct_len: usize,
    chunk_index: u32,
    current: Zeroizing<Vec<u8>>,
    pos: usize,
    finished: bool,
    last_err: Option<VaultError>,
}

impl<R: Read> ChunkedDecryptReader<R> {
    pub(crate) fn new(inner: R, dek: &[u8; KEY_LEN], prefix: [u8; 8], chunk_size: usize) -> Self {
        Self {
            inner,
            dek: Zeroizing::new(*dek),
            prefix,
            max_ct_len: chunk_size.saturating_add(TAG_LEN),
            chunk_index: 0,
            current: Zeroizing::new(Vec::new()),
            pos: 0,
            finished: false,
            last_err: None,
        }
    }

    fn load_next(&mut self) -> VaultResult<()> {
        let mut len_buf = [0u8; 4];
        self.inner
            .read_exact(&mut len_buf)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let ct_len = u32::from_le_bytes(len_buf) as usize;
        if ct_len < TAG_LEN || ct_len > self.max_ct_len {
            return Err(VaultError::InvalidFormat);
        }

        let mut flag = [0u8; 1];
        self.inner
            .read_exact(&mut flag)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let is_final = match flag[0] {
            0 => false,
            1 => true,
            _ => return Err(VaultError::InvalidFormat),
        };

        let mut ct = vec![0u8; ct_len];
        self.inner
            .read_exact(&mut ct)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let nonce = derive_chunk_nonce(&self.prefix, self.chunk_index);
        self.current = decrypt_bytes(
            &self.dek,
            &nonce,
            &ct,
            &chunk_aad(self.chunk_index, is_final),
        )?;
        self.pos = 0;
        self.chunk_index = self
            .chunk_index
            .checked_add(1)
            .ok_or(VaultError::ChunkCounterOverflow)?;

        if is_final {
            // Reject any trailing bytes appended after the final authenticated frame.
            let mut probe = [0u8; 1];
            if self.inner.read(&mut probe)? != 0 {
                return Err(VaultError::AuthenticationFailed);
            }
            self.finished = true;
        }
        Ok(())
    }

    pub(crate) fn take_error(&mut self, fallback: io::Error) -> VaultError {
        self.last_err.take().unwrap_or(VaultError::Io(fallback))
    }
}

impl<R: Read> Read for ChunkedDecryptReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.current.len() {
            if self.finished {
                return Ok(0);
            }
            if let Err(err) = self.load_next() {
                let msg = err.to_string();
                self.last_err = Some(err);
                return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
            }
        }
        let n = out.len().min(self.current.len() - self.pos);
        out[..n].copy_from_slice(&self.current[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
