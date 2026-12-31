//! 日志写到标准错误。

use crate::lock;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    fmt,
    fs::OpenOptions,
    io::{self, Write},
    os::{
        fd::AsFd,
        unix::fs::{FileTypeExt, OpenOptionsExt},
    },
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

/// 启动时调用一次，让所有写日志的地方都不会等
pub fn prepare() {
    // 写日志不能等：读端慢或没人读时，阻塞的 write 会停住唯一的线程。
    // 普通文件不能从 /proc 另开：会丢掉 O_APPEND 和当前位置，从头覆盖原内容。
    // 其余能从 /proc 另开一个文件描述，不会改到父进程共用的状态；
    // socket 打不开，换了用户时终端也打不开，只好改共用的那一个
    let kind = std::fs::metadata("/proc/self/fd/2")
        .ok()
        .map(|meta| meta.file_type());
    let flow_controlled =
        kind.is_none_or(|kind| kind.is_char_device() || kind.is_fifo() || kind.is_socket());
    if flow_controlled {
        let mut options = OpenOptions::new();
        options.write(true);
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
        let _ = match options.open("/proc/self/fd/2") {
            Ok(fd) => rustix::stdio::dup2_stderr(fd),
            Err(_) => rustix::io::ioctl_fionbio(io::stderr(), true),
        };
    }
    // 默认的做法是直接写标准错误，会等
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        if writable(&io::stderr()) {
            report(panic);
        }
    }));
}

/// 现在写得进去，而且没有出错或挂断
fn writable(fd: &impl AsFd) -> bool {
    let mut ready = [PollFd::new(fd, PollFlags::OUT)];
    // 管道可写是指至少还能放下 4096 字节，而一行没有这么长；出错时 poll 也会
    // 返回有事件（POLLOUT|POLLERR），不能当成能写
    poll(&mut ready, Some(&Timespec::default())).is_ok_and(|count| {
        count > 0
            && ready[0].revents().contains(PollFlags::OUT)
            && !ready[0]
                .revents()
                .intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL)
    })
}

/// 上一行只写进去一部分
static CUT: AtomicBool = AtomicBool::new(false);

/// 写一行，返回是否写成。没人收日志时宁可丢掉这一行：
/// 服务只有一个线程，等在这里就全停了
pub fn log(line: fmt::Arguments<'_>) -> bool {
    let stderr = io::stderr();
    if !writable(&stderr) {
        return false;
    }
    let start = if CUT.load(Relaxed) { "\n" } else { "" };
    // 不用 eprintln!：它写不出去会 panic
    let result = (&stderr).write_all(format!("{start}{line}\n").as_bytes());
    CUT.store(result.is_err(), Relaxed);
    result.is_ok()
}

/// 每分钟最多写这么多行。日志总量有限，刷屏会挤掉有用的
pub struct Limited {
    what: &'static str,
    lines: u32,
    /// 这一分钟从何时开始，已经有多少行
    used: Mutex<(Instant, u32)>,
}

impl Limited {
    pub fn new(what: &'static str, lines: u32) -> Self {
        let used = Mutex::new((Instant::now(), 0));
        Self { what, lines, used }
    }

    pub fn log(&self, line: fmt::Arguments<'_>) {
        let mut used = lock(&self.used);
        let (since, count) = &mut *used;
        if since.elapsed() >= Duration::from_secs(60) {
            (*since, *count) = (Instant::now(), 0);
        }
        // 没写成的不算，下次再说
        if *count < self.lines {
            *count += u32::from(log(line));
        } else if *count == self.lines {
            let what = self.what;
            *count += u32::from(log(format_args!(
                "too many {what}, leaving out the rest of this minute"
            )));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 读端已经关掉的管道不能当成可写
    #[test]
    fn a_closed_pipe_is_not_writable() {
        let (reader, writer) = std::io::pipe().unwrap();
        assert!(writable(&writer));
        drop(reader);
        assert!(!writable(&writer));
    }
}
