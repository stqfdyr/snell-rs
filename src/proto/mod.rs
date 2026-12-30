//! 线路格式。
//!
//! 一个方向的字节流是：盐块，然后是一条条记录。每条记录是
//! `前缀 | 加密的头 | 填充 | 加密的载荷`，各段长度和填充内容都由 PSK 决定。
//! 没有载荷的记录表示这个方向结束。

mod filler;
mod message;
mod prf;
mod profile;
mod record;
#[cfg(test)]
mod tests;

pub use message::{
    Datagram, Host, REPLY_PONG, REPLY_TUNNEL, Request, Target, datagram_source, error_reply,
};
pub use profile::Profile;
pub use record::{Decoder, Encoder, Error, Event, Plan};

pub const SALT_LEN: usize = 16;
/// AES-GCM 标签
const TAG_LEN: usize = 16;
/// 加密后的头：7 字节内容加标签
const HEADER_LEN: usize = 7 + TAG_LEN;
