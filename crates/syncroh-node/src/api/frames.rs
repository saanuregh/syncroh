// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The API's framing: a u32 big-endian length, then a postcard body of at most
//! [`MAX_API_FRAME`] bytes.

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

use super::MAX_API_FRAME;

/// Encodes one frame.
pub fn write_frame<T: Serialize>(writer: &mut impl Write, value: &T) -> io::Result<()> {
    let body = postcard::to_allocvec(value).map_err(io::Error::other)?;
    let len = frame_len(body.len())?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body);
    writer.write_all(&frame)?;
    writer.flush()
}

/// Decodes one frame of at most [`MAX_API_FRAME`] bytes.
pub fn read_frame<T: for<'de> Deserialize<'de>>(reader: &mut impl Read) -> io::Result<T> {
    let mut len = [0u8; 4];
    reader.read_exact(&mut len)?;
    let len = check_len(u32::from_be_bytes(len))?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    decode(&body)
}

fn frame_len(len: usize) -> io::Result<u32> {
    if len > MAX_API_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a {len}-byte API message exceeds the {MAX_API_FRAME}-byte limit"),
        ));
    }
    Ok(len as u32)
}

fn check_len(len: u32) -> io::Result<usize> {
    let len = len as usize;
    frame_len(len)?;
    Ok(len)
}

fn decode<T: for<'de> Deserialize<'de>>(body: &[u8]) -> io::Result<T> {
    let (value, rest) = postcard::take_from_bytes(body)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if !rest.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "API message has trailing bytes",
        ));
    }
    Ok(value)
}

/// Reads a whole frame from an async stream (the daemon's side).
#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "only the unix socket server calls it")
)]
pub(crate) async fn read_frame_async<T: for<'de> Deserialize<'de>>(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
) -> io::Result<T> {
    use tokio::io::AsyncReadExt;
    let len = check_len(reader.read_u32().await?)?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    decode(&body)
}

#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "only the unix socket server calls it")
)]
pub(crate) async fn write_frame_async<T: Serialize>(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    value: &T,
) -> io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut frame = Vec::new();
    write_frame(&mut frame, value)?;
    writer.write_all(&frame).await?;
    writer.flush().await
}
