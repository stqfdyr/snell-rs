//! 日志写到标准错误。

use crate::lock;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    fmt,
    io::{self, Write},
    sync::Mutex,
    time::{Duration, Instant},
};

/// 写一行。没人收日志时宁可丢掉这一行：服务只有一个线程，等在这里就全停了
pub fn log(line: fmt::Arguments<'_>) {
    let stderr = io::stderr();
    let mut ready = [PollFd::new(&stderr, PollFlags::OUT)];
    // 管道可写是指至少还能放下 4096 字节，而一行没有这么长
    if poll(&mut ready, Some(&Timespec::default())).is_ok_and(|count| count > 0) {
        // 不用 eprintln!：它写不出去会 panic
        let _ = (&stderr).write_all(format!("{line}\n").as_bytes());
    }
}

/// 每分钟最多写这么多行，多出的只报个数。日志总量有限，刷屏会挤掉有用的
pub struct Limited {
    lines: u32,
    /// 这一分钟从何时开始，已经有多少行
    used: Mutex<(Instant, u32)>,
}

impl Limited {
    pub fn new(lines: u32) -> Self {
        let used = Mutex::new((Instant::now(), 0));
        Self { lines, used }
    }

    pub fn log(&self, line: fmt::Arguments<'_>) {
        let mut used = lock(&self.used);
        let (since, count) = &mut *used;
        if since.elapsed() >= Duration::from_secs(60) {
            if *count > self.lines {
                log(format_args!("{} more lines left out", *count - self.lines));
            }
            (*since, *count) = (Instant::now(), 0);
        }
        *count += 1;
        if *count <= self.lines {
            log(line);
        }
    }
}
