//! Per-channel libp2p request-response codecs.
//!
//! Each channel has its own `Behaviour` with a single protocol ID, so an outbound
//! request can never negotiate a different topic. `ChannelCodec<CH>` additionally
//! enforces:
//! * tx-sensitive channels: frame length must be exactly 16,384 or 32,768 bytes
//!   (`E-0201`), padding must be zero, and the message kind must be whitelisted
//!   (`E-0702`);
//! * general channels: canonical `LEC1` plain frame ≤ 8 MiB.

use crate::error::NetError;
use crate::frame::{channel_requires_bucket, BucketFrame, PlainFrame, BUCKET_SIZES, MAX_P2P_FRAME};
use crate::wire::{validate_kind, Channel, WireMessage};
use futures::io::{AsyncReadExt, AsyncWriteExt};
use libp2p::request_response::Codec;
use libp2p::StreamProtocol;
use std::io;

fn channel_of(ch_id: u8) -> Channel {
    Channel::from_id(ch_id).expect("valid channel id const")
}

fn io_err(e: NetError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

async fn read_message<T>(ch_id: u8, io: &mut T) -> io::Result<WireMessage>
where
    T: futures::AsyncRead + Unpin + Send,
{
    let channel = channel_of(ch_id);
    let mut len_buf = [0u8; 4];
    io.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if channel_requires_bucket(channel) {
        if !BUCKET_SIZES.contains(&len) {
            return Err(io_err(NetError::InvalidFrameSize { got: len }));
        }
    } else if len == 0 || len > MAX_P2P_FRAME {
        return Err(io_err(NetError::InvalidFrame(
            "plain frame length out of bounds",
        )));
    }
    let mut bytes = vec![0u8; len];
    io.read_exact(&mut bytes).await?;
    let frame = if channel_requires_bucket(channel) {
        let bf = BucketFrame::decode_on(channel, &bytes).map_err(io_err)?;
        validate_kind(channel, bf.kind).map_err(io_err)?;
        crate::frame::WireFrame::Bucket(bf)
    } else {
        let pf = PlainFrame::decode_on(channel, &bytes).map_err(io_err)?;
        validate_kind(channel, pf.kind).map_err(io_err)?;
        crate::frame::WireFrame::Plain(pf)
    };
    WireMessage::from_frame(channel, &frame).map_err(io_err)
}

async fn write_message<T>(ch_id: u8, io: &mut T, msg: &WireMessage) -> io::Result<()>
where
    T: futures::AsyncWrite + Unpin + Send,
{
    let channel = channel_of(ch_id);
    validate_kind(channel, msg.kind).map_err(io_err)?;
    let frame = msg
        .to_frame(channel, None)
        .map_err(io_err)?
        .encode()
        .map_err(io_err)?;
    if frame.len() > u32::MAX as usize {
        return Err(io_err(NetError::InvalidFrame("frame > u32")));
    }
    io.write_all(&(frame.len() as u32).to_be_bytes()).await?;
    io.write_all(&frame).await?;
    io.flush().await?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ChannelCodec<const CH: u8>;

impl<const CH: u8> Codec for ChannelCodec<CH> {
    type Protocol = StreamProtocol;
    type Request = WireMessage;
    type Response = WireMessage;

    async fn read_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        read_message(CH, io).await
    }

    async fn read_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        read_message(CH, io).await
    }

    async fn write_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        write_message(CH, io, &req).await
    }

    async fn write_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        res: Self::Response,
    ) -> io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        write_message(CH, io, &res).await
    }
}
