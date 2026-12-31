//! Snell v6 服务端（default 模式）。
//!
//! `proto` 只处理字节，不碰网络、时钟和随机数；其余模块负责连接。

pub mod buffer;
pub mod config;
mod dial;
mod handshake;
mod inbound;
mod log;
pub mod proto;
mod relay;
mod server;
mod udp;

pub use log::log;
pub use server::run;

use std::sync::{Mutex, MutexGuard, PoisonError};

/// 某条连接持锁时出了程序错误，不该连累其他连接
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
