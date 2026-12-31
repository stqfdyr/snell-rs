//! 日志。平时只写服务自身的问题；加 -v 后，出错或偏慢的请求各写一行，正常的不写。
//!
//! 每一行要能单独回答：哪条连接、去哪里、哪一边出的问题、过了多久。

use crate::{dial::DialError, lock, proto::Target};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    fmt::{self, Display},
    io::{self, Write},
    net::SocketAddr,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    net::TcpStream,
    time::{Instant, sleep_until},
};

/// 连接目标超过这么久算慢。内核重发丢掉的 SYN 正好要等一秒，
/// 所以到了一秒就说明途中丢了包，或者 DNS、目标没有及时回应
const SLOW_CONNECT: Duration = Duration::from_secs(1);
/// 数据发给目标后，这么久才等到第一个字节算慢
const SLOW_ANSWER: Duration = Duration::from_secs(3);
/// 每分钟最多写这么多行。没有密钥的人单独限量，扫描再多也挤不掉有用的行，
/// 日志也不会很快轮换掉
const CLIENT_LINES: u64 = 60;
const STRANGER_LINES: u64 = 5;
const REPLAY_LINES: u64 = 5;
const STUCK_LINES: u64 = 5;
/// 多久看一次服务有没有卡住，晚了多久算卡住
const CHECK: Duration = Duration::from_millis(100);
const STUCK: Duration = Duration::from_millis(100);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
/// 一个 UDP 会话里最多分别说明这么多个目标，其余的只计数
const UDP_TARGETS: usize = 8;

/// 写一行日志。日志没人收时宁可丢掉这一行：服务只有一个线程，等在这里就全停了
pub fn log(line: fmt::Arguments<'_>) {
    let stderr = io::stderr();
    let mut ready = [PollFd::new(&stderr, PollFlags::OUT)];
    // 管道可写是指至少还能放下 4096 字节，而一行没有这么长
    if poll(&mut ready, Some(&Timespec::default())).is_ok_and(|count| count > 0) {
        // 拼好再写，一行只用一次系统调用。写不出去也不管，所以不用 eprintln!，它会 panic
        let _ = (&stderr).write_all(format!("{line}\n").as_bytes());
    }
}

/// 一分钟内还能写多少行
struct Quota {
    limit: u64,
    used: AtomicU64,
}

impl Quota {
    const fn new(limit: u64) -> Self {
        let used = AtomicU64::new(0);
        Self { limit, used }
    }

    fn take(&self) -> bool {
        self.used.fetch_add(1, Relaxed) < self.limit
    }

    /// 重新开始计，返回上一分钟略去了多少行
    fn renew(&self) -> u64 {
        self.used.swap(0, Relaxed).saturating_sub(self.limit)
    }
}

/// 这一小时里各有多少
#[derive(Default)]
struct Counts {
    requests: AtomicU64,
    udp: AtomicU64,
    slow: AtomicU64,
    unreachable: AtomicU64,
    broken: AtomicU64,
    strangers: AtomicU64,
    replays: AtomicU64,
    malformed: AtomicU64,
}

pub struct Journal {
    verbose: bool,
    clients: Quota,
    strangers: Quota,
    replays: Quota,
    counts: Counts,
    open: AtomicU64,
}

impl Journal {
    pub fn new(verbose: bool) -> Self {
        Self {
            verbose,
            clients: Quota::new(CLIENT_LINES),
            strangers: Quota::new(STRANGER_LINES),
            replays: Quota::new(REPLAY_LINES),
            counts: Counts::default(),
            open: AtomicU64::new(0),
        }
    }

    pub fn connection(&self, peer: SocketAddr) -> Connection<'_> {
        self.open.fetch_add(1, Relaxed);
        Connection {
            journal: self,
            peer,
        }
    }

    /// 定时要做的事：发现服务卡住、每分钟恢复限量、每小时汇总。不返回
    pub async fn keep(&self) {
        if !self.verbose {
            return std::future::pending().await;
        }
        let start = Instant::now();
        let (mut minute, mut hour) = (start + MINUTE, start + HOUR);
        let stuck = Quota::new(STUCK_LINES);
        loop {
            let due = Instant::now() + CHECK;
            sleep_until(due).await;
            let now = Instant::now();
            if now - due > STUCK && stuck.take() {
                log(format_args!(
                    "the server or the machine was stuck for {:.1?}",
                    now - due
                ));
            }
            if now >= minute {
                minute = now + MINUTE;
                for (quota, whom) in [
                    (&self.clients, "clients"),
                    (&self.strangers, "connections without the key"),
                    (&self.replays, "replayed or malformed connections"),
                    (&stuck, "being stuck"),
                ] {
                    let left_out = quota.renew();
                    if left_out > 0 {
                        log(format_args!("{left_out} more lines about {whom} left out"));
                    }
                }
            }
            if now >= hour {
                hour = now + HOUR;
                log(format_args!("last hour: {}", self.summary()));
            }
        }
    }

    /// 有了总数，才知道出错的算多还是少
    fn summary(&self) -> String {
        let counts = &self.counts;
        let [
            requests,
            udp,
            slow,
            unreachable,
            broken,
            strangers,
            replays,
            malformed,
        ] = [
            &counts.requests,
            &counts.udp,
            &counts.slow,
            &counts.unreachable,
            &counts.broken,
            &counts.strangers,
            &counts.replays,
            &counts.malformed,
        ]
        .map(|count| count.swap(0, Relaxed));
        format!(
            "{requests} requests ({slow} slow, {unreachable} not connected, \
             {broken} broken), {udp} udp sessions, {strangers} connections without the key, {replays} replayed, {malformed} malformed; \
             now {} connections, {} memory",
            self.open.load(Relaxed),
            memory().as_deref().unwrap_or("unknown"),
        )
    }
}

/// 眼下占用的物理内存
fn memory() -> Option<String> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?;
    Some(line.trim().to_owned())
}

/// 一条客户端连接。地址带端口，同一条连接的各行能对上
pub struct Connection<'a> {
    journal: &'a Journal,
    peer: SocketAddr,
}

impl Drop for Connection<'_> {
    fn drop(&mut self) {
        self.journal.open.fetch_sub(1, Relaxed);
    }
}

impl<'a> Connection<'a> {
    /// 没能证明自己有密钥
    pub fn rejected(&self, why: &dyn Display) {
        self.journal.counts.strangers.fetch_add(1, Relaxed);
        if self.journal.verbose && self.journal.strangers.take() {
            log(format_args!("[{}] no valid key: {why}", self.peer));
        }
    }

    /// 有人把截获的连接原样重发。扫描的人造不出来，说明有人盯上了，
    /// 所以单独限量，不会被普通扫描挤掉
    pub fn replayed(&self) {
        self.journal.counts.replays.fetch_add(1, Relaxed);
        if self.journal.verbose && self.journal.replays.take() {
            log(format_args!(
                "[{}] replayed: this connection was made before, refused",
                self.peer
            ));
        }
    }

    /// 解得开，但看不懂。密钥是对的，或者是把服务端发出的数据原样发了回来。
    /// 两样都要有真实的流量才做得到，所以也不与扫描的人共用限量
    pub fn malformed(&self) {
        self.journal.counts.malformed.fetch_add(1, Relaxed);
        if self.journal.verbose && self.journal.replays.take() {
            log(format_args!(
                "[{}] malformed: decrypted, but not a request we know",
                self.peer
            ));
        }
    }

    /// 与客户端之间的连接不能再用，当时没有在转发 TCP
    pub fn lost(&self, error: &io::Error) {
        if error.kind() == io::ErrorKind::InvalidData {
            self.write(format_args!("bad data from the client: {error}"));
        } else {
            self.write(format_args!("lost the client: {error}"));
        }
    }

    pub fn request<'b>(&'b self, target: &'b Target) -> Request<'b> {
        self.journal.counts.requests.fetch_add(1, Relaxed);
        Request {
            connection: self,
            target,
            start: Instant::now(),
        }
    }

    pub fn udp(&self) -> Session<'_> {
        self.journal.counts.udp.fetch_add(1, Relaxed);
        Session {
            connection: self,
            start: Instant::now(),
            sent: AtomicU64::new(0),
            received: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            resolving: Mutex::default(),
            named: Mutex::default(),
        }
    }

    fn write(&self, line: fmt::Arguments<'_>) {
        if self.journal.verbose && self.journal.clients.take() {
            log(format_args!("[{}] {line}", self.peer));
        }
    }
}

/// 出错的是哪一边
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Client,
    Target,
}

impl Display for Side {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Client => "client",
            Self::Target => "target",
        })
    }
}

/// 一个 TCP 请求
pub struct Request<'a> {
    connection: &'a Connection<'a>,
    target: &'a Target,
    start: Instant,
}

impl Request<'_> {
    /// `looked_up` 是查到第一个地址用了多久，目标本来就是地址时没有
    pub fn connected(&self, looked_up: Option<Duration>, stream: &TcpStream) {
        let took = self.start.elapsed();
        if took < SLOW_CONNECT {
            return;
        }
        self.slow();
        let address = stream.peer_addr().map(|address| address.ip().to_string());
        self.connection.write(format_args!(
            "{} slow to connect: {took:.1?}{}, using {}",
            self.target,
            Dns(looked_up),
            address.as_deref().unwrap_or("an unknown address"),
        ));
    }

    pub fn unreachable(&self, looked_up: Option<Duration>, error: &DialError) {
        let counts = &self.connection.journal.counts;
        counts.unreachable.fetch_add(1, Relaxed);
        self.connection.write(format_args!(
            "{} not connected: {error} after {:.1?}{}",
            self.target,
            self.start.elapsed(),
            Dns(looked_up),
        ));
    }

    /// 目标回了第一段数据；`asked` 是在那之前最后一次把数据发给它的时刻
    pub fn answered(&self, asked: Option<Instant>) {
        let Some(took) = asked.map(|asked| asked.elapsed()) else {
            return;
        };
        if took >= SLOW_ANSWER {
            self.slow();
            self.connection.write(format_args!(
                "{} slow to answer: {took:.1?} after the last data",
                self.target
            ));
        }
    }

    /// 目标收了数据，一个字节都没回就结束了
    pub fn unanswered(&self, up: u64) {
        self.broken(format_args!("target closed without answering"), up, 0);
    }

    pub fn failed(&self, side: Side, error: &io::Error, up: u64, down: u64) {
        self.broken(format_args!("{side} side: {error}"), up, down);
    }

    fn broken(&self, what: fmt::Arguments<'_>, up: u64, down: u64) {
        let counts = &self.connection.journal.counts;
        counts.broken.fetch_add(1, Relaxed);
        self.connection.write(format_args!(
            "{} broken: {what} after {:.1?}, {up} bytes up, {down} down",
            self.target,
            self.start.elapsed(),
        ));
    }

    fn slow(&self) {
        let counts = &self.connection.journal.counts;
        counts.slow.fetch_add(1, Relaxed);
    }
}

struct Dns(Option<Duration>);

impl Display for Dns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(took) => write!(f, " (dns {took:.1?})"),
            None => Ok(()),
        }
    }
}

/// 一个 UDP 会话
pub struct Session<'a> {
    connection: &'a Connection<'a>,
    start: Instant,
    sent: AtomicU64,
    received: AtomicU64,
    dropped: AtomicU64,
    /// 有包在等解析结果的目标，每个包一项
    resolving: Mutex<Vec<Target>>,
    /// 已经说明过的目标
    named: Mutex<Vec<String>>,
}

impl Session<'_> {
    pub fn sent(&self) {
        self.sent.fetch_add(1, Relaxed);
    }

    pub fn received(&self) {
        self.received.fetch_add(1, Relaxed);
    }

    /// 本机的 UDP 端口出了问题，与客户端和目标都无关
    pub fn failed(&self, error: &io::Error) {
        self.connection
            .write(format_args!("udp failed on this server: {error}"));
    }

    pub fn resolving(&self, target: &Target) {
        lock(&self.resolving).push(target.clone());
    }

    pub fn resolved(&self, target: &Target) {
        let mut resolving = lock(&self.resolving);
        if let Some(at) = resolving.iter().position(|one| one == target) {
            resolving.swap_remove(at);
        }
    }

    /// 丢掉了一个包。每个目标只说明第一次，一直发不出去时不会刷屏
    pub fn dropped(&self, whom: &dyn Display, why: &dyn Display) {
        self.dropped.fetch_add(1, Relaxed);
        if !self.connection.journal.verbose {
            return;
        }
        let mut named = lock(&self.named);
        if named.len() == UDP_TARGETS {
            return;
        }
        let whom = whom.to_string();
        if !named.contains(&whom) {
            self.connection
                .write(format_args!("udp {whom} dropped: {why}"));
            named.push(whom);
        }
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        for target in std::mem::take(&mut *lock(&self.resolving)) {
            self.dropped(&target, &"no answer from DNS before the session ended");
        }
        let [sent, received, dropped] =
            [&self.sent, &self.received, &self.dropped].map(|count| count.load(Relaxed));
        if dropped > 0 || (sent > 0 && received == 0) {
            self.connection.write(format_args!(
                "udp session ended after {:.1?}: {sent} packets up, {received} down, {dropped} dropped",
                self.start.elapsed(),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Host;

    #[test]
    fn quota_counts_what_it_left_out() {
        let quota = Quota::new(2);
        assert_eq!(
            [(); 5].map(|()| quota.take()),
            [true, true, false, false, false]
        );
        assert_eq!(quota.renew(), 3);
        assert!(quota.take());
        assert_eq!(quota.renew(), 0);
    }

    #[test]
    fn summary_covers_one_hour() {
        let journal = Journal::new(true);
        let connection = journal.connection(([192, 0, 2, 1], 5).into());
        let target = Target {
            host: Host::Name("a.test".into()),
            port: 443,
        };
        connection.request(&target).unanswered(5);
        drop(connection.udp());
        let first = journal.summary();
        let want = "1 requests (0 slow, 0 not connected, 1 broken), 1 udp sessions, \
                    0 connections without the key, 0 replayed, 0 malformed; now 1 connections, ";
        assert!(first.starts_with(want), "{first}");
        assert!(first.ends_with(" kB memory"), "{first}");
        drop(connection);
        let second = journal.summary();
        assert!(second.starts_with("0 requests") && second.contains("now 0 connections"));
    }
}
