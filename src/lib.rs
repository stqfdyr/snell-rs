//! Snell v6 服务端（default 模式）。
//!
//! `proto` 只处理字节，不碰网络、时钟和随机数；其余模块负责连接。

pub mod buffer;
pub mod config;
mod dial;
mod handshake;
mod inbound;
pub mod proto;
mod relay;
mod server;
mod udp;

pub use server::run;
