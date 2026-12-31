//! 日志写到标准错误。

use crate::lock;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    fmt,
    fs::OpenOptions,
    io::{self, IsTerminal, Write},
    os::unix::fs::OpenOptionsExt,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

/// 启动时调用一次，让所有写日志的地方都不会等
pub fn prepare() {
    // 终端说可写时，剩下的地方可能放不下一行，所以要另外打开成不等待的
    if io::stderr().is_terminal() {
        let mut options = OpenOptions::new();
        options.write(true);
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
        let _ = match options.open("/proc/self/fd/2") {
            Ok(terminal) => rustix::stdio::dup2_stderr(terminal),
            // 换了用户就没有权限另外打开，只好连同启动它的 shell 一起改
            Err(_) => rustix::io::ioctl_fionbio(io::stderr(), true),
        };
    }
    // 默认的做法是直接写标准错误，会等
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        if writable() {
            report(panic);
        }
    }));
}

fn writable() -> bool {
    let stderr = io::stderr();
    let mut ready = [PollFd::new(&stderr, PollFlags::OUT)];
    // 管道可写是指至少还能放下 4096 字节，而一行没有这么长
    poll(&mut ready, Some(&Timespec::default())).is_ok_and(|count| count > 0)
}

/// 上一行只写进去一部分
static CUT: AtomicBool = AtomicBool::new(false);

/// 写一行，返回是否写成。没人收日志时宁可丢掉这一行：
/// 服务只有一个线程，等在这里就全停了
pub fn log(line: fmt::Arguments<'_>) -> bool {
    if !writable() {
        return false;
    }
    let start = if CUT.load(Relaxed) { "\n" } else { "" };
    // 不用 eprintln!：它写不出去会 panic
    let result = io::stderr().write_all(format!("{start}{line}\n").as_bytes());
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
