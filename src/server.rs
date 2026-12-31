//! 监听、认证、按请求分派。

use crate::{
    config::Config,
    dial::{Dialer, tune},
    handshake::{Salts, Waiting},
    inbound::Inbound,
    lock,
    log::{Limited, log},
    proto::{Decoder, Event, Profile, REPLY_PONG, Request, error_reply},
    relay::{Outbound, Stop, relay},
    udp,
};
use rustix::process::{Resource, getrlimit, setrlimit};
use socket2::{Domain, Socket, Type};
use std::{
    fmt::Display,
    io::{self, ErrorKind},
    net::SocketAddr,
    os::fd::AsRawFd,
    path::Path,
    pin::pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};

/// 首包随 SYN 到达、握手还没完成的连接最多这么多，超出的照常握手。官方是 5，
/// 打开一个网页就会同时新建几十条，不够用
const FAST_OPEN_QUEUE: libc::c_int = 256;
/// 认证的时限，单位毫秒，每条连接随机取一个。认证失败也等到这时才断，
/// 从外面就分不出服务端是在等数据还是已经认定你没有密钥
const HANDSHAKE_MILLIS: (u64, u64) = (10_000, 30_000);
/// 同时等待认证的连接数上限。描述符不多时只许占四分之一，剩下的留给真客户端
const MAX_WAITING: u64 = 4096;
/// 复用连接等下一个请求的时限。要比客户端留着连接的时间（约 180 秒）长，
/// 否则客户端可能正好用上一条刚被我们关掉的连接
const REUSE_IDLE: Duration = Duration::from_secs(300);
/// 关闭前等客户端收完的时限。正常的客户端一收完就关；收得慢的客户端若还在发数据，
/// 关早了内核会发 RST，没收完的就丢了
const CLOSE_WAIT: Duration = Duration::from_secs(300);
/// 连接目标超过这么久就写进日志。内核重发丢掉的 SYN 正好要等一秒，
/// 所以到了一秒就说明途中丢了包，或者 DNS、目标没有及时回应
const SLOW_CONNECT: Duration = Duration::from_secs(1);
/// 每分钟最多写多少行。没有密钥的人单独算，扫描再多也挤不掉客户端的
const CLIENT_LINES: u32 = 60;
const STRANGER_LINES: u32 = 10;

struct Shared {
    profile: Arc<Profile>,
    dialer: Arc<Dialer>,
    salts: Mutex<Salts>,
    waiting: Waiting,
    verbose: bool,
    clients: Limited,
    /// 一个 UDP 会话就能有上千个目标，不能挤掉 TCP 的
    datagrams: Limited,
    /// 重放等，对方确实有密钥发出的数据，不能被扫描挤掉
    probes: Limited,
    strangers: Limited,
}

impl Shared {
    /// 与某条连接有关的都要加 -v 才写
    fn note(&self, limited: &Limited, peer: SocketAddr, what: &dyn Display) {
        if self.verbose {
            limited.log(format_args!("[{peer}] {what}"));
        }
    }
}

/// 运行服务。只有启动失败或监听意外停止才返回
pub async fn run(config: Config, state: Option<&Path>, verbose: bool) -> Result<(), String> {
    crate::log::prepare();
    let salts = match state {
        Some(directory) => Salts::stored_in(directory)
            .map_err(|e| format!("cannot use replay records in {}: {e}", directory.display()))?,
        None => {
            log(format_args!(
                "no state directory, replay records will be lost on restart"
            ));
            Salts::in_memory()
        }
    };
    let shared = Arc::new(Shared {
        profile: Arc::new(Profile::new(&config.psk)),
        dialer: Arc::new(Dialer::new(&config)?),
        salts: Mutex::new(salts),
        waiting: Waiting::new((raise_file_limit() / 4).min(MAX_WAITING) as usize),
        verbose,
        clients: Limited::new("failed requests", CLIENT_LINES),
        datagrams: Limited::new("UDP failures", CLIENT_LINES),
        probes: Limited::new("refusals of the right key", STRANGER_LINES),
        strangers: Limited::new("connections without the key", STRANGER_LINES),
    });
    let mut listeners = Vec::new();
    for &address in &config.listen {
        // [::] 平时也收 IPv4；同一端口另外写了 IPv4 地址时就只收 IPv6，否则两者冲突
        let separate = config
            .listen
            .iter()
            .any(|a| a.is_ipv4() && a.port() == address.port());
        listeners.push(
            listen(address, separate).map_err(|e| format!("cannot listen on {address}: {e}"))?,
        );
        log(format_args!(
            "snell-rs {} listening on {address}",
            env!("CARGO_PKG_VERSION")
        ));
    }
    let mut accepting = JoinSet::new();
    for listener in listeners {
        accepting.spawn(accept(listener, shared.clone()));
    }
    // 不会自己结束，只可能是程序出错。退出后由 systemd 重启，好过活着却不收连接
    accepting.join_next().await;
    Err("stopped accepting connections".into())
}

/// 每条连接要占两个描述符，默认的软上限 1024 不够用。返回提高后的上限
fn raise_file_limit() -> u64 {
    let mut limit = getrlimit(Resource::Nofile);
    limit.current = limit.maximum;
    let _ = setrlimit(Resource::Nofile, limit);
    getrlimit(Resource::Nofile).current.unwrap_or(u64::MAX)
}

fn listen(address: SocketAddr, only_v6: bool) -> io::Result<TcpListener> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM.nonblocking(),
        None,
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(only_v6)?;
    }
    socket.set_reuse_address(true)?;
    // 收进来的连接继承这些设置，不必每条再设一遍
    tune(&socket)?;
    socket.bind(&address.into())?;
    // 队列满了内核会丢掉请求，对方一秒后才重试；4096 是内核默认允许的上限
    socket.listen(4096)?;
    enable_fast_open(&socket);
    TcpListener::from_std(socket.into())
}

/// 客户端的首包可以随 SYN 一起到，少等一个来回。开不了也不影响使用，所以不管结果
#[allow(unsafe_code)]
fn enable_fast_open(socket: &Socket) {
    // SAFETY: 描述符在调用期间有效，指针与长度说的是同一个整数
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_FASTOPEN,
            std::ptr::from_ref(&FAST_OPEN_QUEUE).cast(),
            size_of_val(&FAST_OPEN_QUEUE) as libc::socklen_t,
        );
    }
}

async fn accept(listener: TcpListener, shared: Arc<Shared>) {
    // 描述符用完时每秒失败十次。单独限量，不与客户端的行互相挤
    let failures = Limited::new("failures to accept", 1);
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let shared = shared.clone();
                tokio::spawn(async move { serve(stream, peer, &shared).await });
            }
            Err(e) => {
                // 多半是描述符用完了；等一等，别空转
                failures.log(format_args!("cannot accept a connection: {e}"));
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn serve(mut stream: TcpStream, peer: SocketAddr, shared: &Shared) {
    let (reader, writer) = stream.split();
    let mut inbound = Inbound::new(reader, Decoder::new(shared.profile.clone()));
    let mut outbound = Outbound::new(writer, shared.profile.clone());
    let Some(first) = first_request(&mut inbound, peer, shared).await else {
        return;
    };
    if let Err(e) = requests(first, &mut inbound, &mut outbound, peer, shared).await {
        shared.note(&shared.clients, peer, &e);
    }

    // 直接关闭时如果还有没读的数据，内核会发 RST，客户端可能因此丢掉最后收到的内容
    outbound.close().await;
    let _ = timeout(CLOSE_WAIT, inbound.discard()).await;
}

/// 等第一个请求。凡是不能证明自己有密钥的，表现都一样：不回应，到时限断开
async fn first_request(
    inbound: &mut Inbound<'_>,
    peer: SocketAddr,
    shared: &Shared,
) -> Option<Vec<u8>> {
    let mut place = shared.waiting.enter();
    let mut deadline = pin!(sleep(handshake_limit()));
    let result = tokio::select! {
        result = authenticate(inbound, shared) => result,
        () = place.evicted() => Err(io::Error::other("evicted: too many unauthenticated connections")),
        () = &mut deadline => Err(io::Error::new(ErrorKind::TimedOut, "no complete request in time")),
    };
    let error = match result {
        Ok(record) => return Some(record),
        Err(error) => error,
    };
    let recognised = error.kind() == ErrorKind::PermissionDenied;
    let (limited, key) = if inbound.decoder.salt().is_some() {
        (&shared.probes, ", though the key is right")
    } else {
        (&shared.strangers, "")
    };
    shared.note(limited, peer, &format_args!("refused{key}: {error}"));
    if recognised {
        tokio::select! {
            _ = inbound.discard() => {}
            () = place.evicted() => {}
            () = deadline => {}
        }
    }
    None
}

/// 错误为 `PermissionDenied` 时，对方还连着
async fn authenticate(inbound: &mut Inbound<'_>, shared: &Shared) -> io::Result<Vec<u8>> {
    let result = inbound.next().await;
    let salt = inbound.decoder.salt().copied();
    let error = match (result, salt) {
        (Ok(None), _) => {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "closed before the first request was complete",
            ));
        }
        (Ok(Some(Event::Data(range))), Some(salt)) => {
            let record = inbound.bytes(range);
            if Request::parse(record).is_none() {
                // 把服务端发出的数据原样发回来，也能走到这里，所以要先于记盐检查
                "malformed request".into()
            } else if !lock(&shared.salts).insert(&salt) {
                "replay of an earlier connection".into()
            } else {
                return Ok(record.to_vec());
            }
        }
        (Ok(Some(_)), _) => "malformed request".into(),
        (Err(e), Some(_)) if e.kind() == ErrorKind::InvalidData => {
            format!("damaged data: {e}")
        }
        (Err(e), None) if e.kind() == ErrorKind::InvalidData => {
            format!("wrong key or mode, or not a Snell client: {e}")
        }
        (Err(e), _) => return Err(e),
    };
    Err(io::Error::new(ErrorKind::PermissionDenied, error))
}

fn handshake_limit() -> Duration {
    let mut raw = [0; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw)
        .expect("kernel randomness is always available");
    let (min, max) = HANDSHAKE_MILLIS;
    Duration::from_millis(min + u64::from_le_bytes(raw) % (max - min))
}

async fn requests(
    mut record: Vec<u8>,
    inbound: &mut Inbound<'_>,
    outbound: &mut Outbound<'_>,
    peer: SocketAddr,
    shared: &Shared,
) -> io::Result<()> {
    loop {
        match Request::parse(&record) {
            None => return Err(io::Error::new(ErrorKind::InvalidData, "malformed request")),
            Some(Request::Ping) => return outbound.send(&[REPLY_PONG]).await,
            Some(Request::Udp) => {
                let note = |what: &dyn Display| shared.note(&shared.datagrams, peer, what);
                let result = udp::serve(inbound, outbound, &shared.dialer, note).await;
                return match result {
                    Err(e) if matches!(e.kind(), ErrorKind::InvalidData | ErrorKind::Other) => {
                        Err(io::Error::other(format!("udp session: {e}")))
                    }
                    // 客户端断开了，没有什么受影响
                    _ => Ok(()),
                };
            }
            Some(Request::Connect {
                reuse,
                target,
                data,
            }) => {
                let early = data.to_vec();
                record = Vec::new();
                inbound.park();
                let start = Instant::now();
                let stream = match shared.dialer.connect(&target).await {
                    Ok(stream) => stream,
                    Err(e) => {
                        let took = start.elapsed();
                        let why = format!("cannot connect to {target}: {e}, after {took:.1?}");
                        // 客户端可能已经走了，发不出去也要说清楚原来的问题
                        let _ = outbound.send(&error_reply(e.code, e.message)).await;
                        return Err(io::Error::other(why));
                    }
                };
                let took = start.elapsed();
                if took >= SLOW_CONNECT {
                    let line = format_args!("slow to connect to {target}: {took:.1?}");
                    shared.note(&shared.clients, peer, &line);
                }
                match relay(inbound, outbound, stream, early, reuse).await {
                    Ok(()) => {}
                    Err(Stop::Done) => return Ok(()),
                    Err(Stop::Failed(e)) => {
                        let took = start.elapsed();
                        let why = format!("{target}: {e}, after {took:.1?}");
                        return Err(io::Error::other(why));
                    }
                }
            }
        }
        let Ok(next) = timeout(REUSE_IDLE, inbound.next()).await else {
            return Ok(());
        };
        let range = match next {
            Ok(Some(Event::Data(range))) => range,
            Err(e) if e.kind() == ErrorKind::InvalidData => {
                return Err(io::Error::other(format!("between requests: {e}")));
            }
            _ if inbound.is_mid_record() => {
                return Err(io::Error::other(
                    "client side: closed in the middle of a request",
                ));
            }
            // 空着的连接断了，没有请求受影响
            _ => return Ok(()),
        };
        record.extend_from_slice(inbound.bytes(range));
    }
}
