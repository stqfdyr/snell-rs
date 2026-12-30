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

use std::{
    fmt,
    io::{self, Write},
    sync::{Mutex, MutexGuard, PoisonError},
};

/// 写一行日志。不用 `eprintln!`：它写不出去会 panic，而日志没人收时服务应该照常
fn log(line: fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr(), "{line}");
}

/// 某条连接持锁时出了程序错误，不该连累其他连接
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
