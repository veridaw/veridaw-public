//! Streaming `RFC 1952` gzip decompressor bounded at `512 MiB` with incremental `BLAKE3`.

use crate::error::AbletonError;
use flate2::read::GzDecoder;
use forensic_types::Blake3Hex;
use std::io::{self, BufReader, Cursor, Read};

/// Hard cap (`512 MiB`) on decompressed `.als` XML payloads to defeat zip/gzip bombs.
pub const MAX_ALS_DECOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const LIMIT_EXCEEDED_MARKER: &str = "veridaw_decompression_limit_exceeded";

/// Streaming reader wrapping a decompressor, enforcing a strict byte ceiling and hashing bytes read.
pub struct BoundedHashReader<R: Read> {
    inner: R,
    limit_bytes: u64,
    bytes_read: u64,
    hasher: blake3::Hasher,
}

impl<R: Read> BoundedHashReader<R> {
    /// Creates a reader capped at the default `512 MiB` limit.
    #[must_use]
    pub fn new_default(inner: R) -> Self {
        Self::with_limit(inner, MAX_ALS_DECOMPRESSED_BYTES)
    }

    /// Creates a reader with an explicit byte limit (used for unit testing and custom caps).
    #[must_use]
    pub fn with_limit(inner: R, limit_bytes: u64) -> Self {
        Self {
            inner,
            limit_bytes,
            bytes_read: 0,
            hasher: blake3::Hasher::new(),
        }
    }

    /// Total number of decompressed bytes read so far.
    #[must_use]
    pub const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Finalizes the incremental `BLAKE3` hash over the decompressed stream.
    #[must_use]
    pub fn into_blake3_hex(self) -> Blake3Hex {
        Blake3Hex::from_bytes(*self.hasher.finalize().as_bytes())
    }
}

impl<R: Read> Read for BoundedHashReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.limit_bytes.saturating_sub(self.bytes_read);
        if remaining == 0 {
            let mut probe = [0u8; 1];
            let extra = self.inner.read(&mut probe)?;
            if extra > 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    LIMIT_EXCEEDED_MARKER,
                ));
            }
            return Ok(0);
        }

        let max_chunk = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let n = self.inner.read(&mut buf[..max_chunk])?;
        if n > 0 {
            self.bytes_read = self.bytes_read.saturating_add(n as u64);
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

/// Type alias for a streaming bounded `RFC 1952` gzip reader over a byte slice.
pub type BoundedAlsStream<'a> = BufReader<BoundedHashReader<GzDecoder<Cursor<&'a [u8]>>>>;

/// Validates `RFC 1952` magic bytes and constructs a streaming bounded decompressor.
pub fn open_bounded_als_stream(
    als_bytes: &[u8],
    limit_bytes: u64,
) -> Result<BoundedAlsStream<'_>, AbletonError> {
    if als_bytes.len() < 10 || als_bytes[..2] != GZIP_MAGIC {
        return Err(AbletonError::InvalidGzipStream);
    }
    let decoder = GzDecoder::new(Cursor::new(als_bytes));
    let bounded = BoundedHashReader::with_limit(decoder, limit_bytes);
    Ok(BufReader::with_capacity(64 * 1024, bounded))
}

/// Inspects an `io::Error` chain to map decompression limit breaches cleanly to `AbletonError`.
#[must_use]
pub fn map_stream_io_error(err: &io::Error, limit_bytes: u64) -> AbletonError {
    if err.to_string().contains(LIMIT_EXCEEDED_MARKER) {
        AbletonError::DecompressionLimitExceeded { limit_bytes }
    } else if err.kind() == io::ErrorKind::InvalidInput
        || err.kind() == io::ErrorKind::UnexpectedEof
        || err.kind() == io::ErrorKind::InvalidData
    {
        AbletonError::InvalidGzipStream
    } else {
        AbletonError::SourceIo(err.to_string())
    }
}
