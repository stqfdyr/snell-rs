//! UDP 会话：客户端经 TCP 把一个个包送来，由一个本地端口统一收发。

use crate::{
    buffer::Buffer,
    dial::{DialError, Dialer},
    inbound::Inbound,
    lock,
    proto::{Datagram, Event, Host, REPLY_TUNNEL, Target, datagram_source},
    relay::Outbound,
};
use socket2::{Domain, Socket, Type};
use std::{
    collections::{HashMap, HashSet},
    fmt::Display,
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    task::JoinSet,
    time::{Instant, sleep_until},
};

/// 两个方向都没有包超过这么久就结束会话（RFC 4787 对 NAT 的建议值）
const IDLE: Duration = Duration::from_secs(300);
/// 每个会话同时解析的域名包，多出来的丢掉
const MAX_RESOLVING: usize = 64;
/// 每个会话记住的目标个数
const MAX_KNOWN: usize = 1024;
/// 攒到这么多就发给客户端
const FLUSH: usize = 64 << 10;
const MAX_DATAGRAM: usize = 65535;

pub async fn serve(
    inbound: &mut Inbound<'_>,
    client: &mut Outbound<'_>,
    dialer: &Arc<Dialer>,
    note: impl Fn(&dyn Display),
) -> io::Result<()> {
    client.send(&[REPLY_TUNNEL]).await?;
    let (socket, dual) =
        bind().map_err(|e| io::Error::other(format!("cannot open a UDP port: {e}")))?;
    let last = std::sync::Mutex::new(Instant::now());
    let active = || *lock(&last) = Instant::now();
    let idle = async {
        loop {
            let deadline = *lock(&last) + IDLE;
            if deadline <= Instant::now() {
                return;
            }
            sleep_until(deadline).await;
        }
    };
    tokio::select! {
        result = to_targets(inbound, &socket, dual, dialer, &note, active) => result,
        result = to_client(client, &socket, active) => result,
        () = idle => Ok(()),
    }
}

/// 尽量用一个能同时收发 IPv4 与 IPv6 的端口；本机关掉 IPv6 时只用 IPv4
fn bind() -> io::Result<(UdpSocket, bool)> {
    let dual = || {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM.nonblocking(), None)?;
        socket.set_only_v6(false)?;
        socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
        UdpSocket::from_std(socket.into())
    };
    if let Ok(socket) = dual() {
        return Ok((socket, true));
    }
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.set_nonblocking(true)?;
    Ok((UdpSocket::from_std(socket)?, false))
}

async fn to_targets(
    inbound: &mut Inbound<'_>,
    socket: &UdpSocket,
    dual: bool,
    dialer: &Arc<Dialer>,
    note: impl Fn(&dyn Display),
    active: impl Fn(),
) -> io::Result<()> {
    // 每个目标只判断或解析一次，同一会话里不换地址；None 表示不许访问
    let mut known: HashMap<Target, Option<SocketAddr>> = HashMap::new();
    let mut resolving = JoinSet::new();
    let mut pending = HashSet::new();
    // 同样的话只说一次：同一个地方往往会连着发很多包
    let mut told = HashSet::new();
    let mut failed = |target: &Target, why: &dyn Display| {
        if told.len() >= MAX_KNOWN {
            return;
        }
        let line = format!("udp to {target} failed: {why}");
        if !told.contains(&line) {
            note(&line);
            told.insert(line);
        }
    };
    loop {
        let (target, address, payload) = tokio::select! {
            event = inbound.next() => {
                let Ok(Some(Event::Data(range))) = event else {
                    for target in &pending {
                        failed(target, &"the client left while waiting for DNS");
                    }
                    return event.map(|_| ());
                };
                let Some(Datagram { target, payload }) = Datagram::parse(inbound.bytes(range)) else {
                    return Err(io::Error::new(ErrorKind::InvalidData, "malformed UDP packet"));
                };
                active();
                let address = known.get(&target).copied().or_else(|| match target.host {
                    Host::Ip(ip) => Some(dialer.allows(ip).then_some(SocketAddr::new(ip, target.port))),
                    Host::Name(_) => None,
                });
                if let Some(address) = address {
                    if let Err(e) = send(socket, dual, address, payload).await {
                        failed(&target, &e);
                    }
                    remember(&mut known, target, address);
                } else if resolving.len() < MAX_RESOLVING {
                    let (dialer, payload) = (dialer.clone(), payload.to_vec());
                    pending.insert(target.clone());
                    resolving.spawn(async move {
                        let found = dialer.resolve(&target).await;
                        (target, found, payload)
                    });
                } else {
                    failed(&target, &"too many names being looked up");
                }
                continue;
            }
            Some(Ok((target, found, payload))) = resolving.join_next() => {
                pending.remove(&target);
                let address = match found {
                    Ok(address) => Some(address),
                    Err(DialError::FORBIDDEN) => None,
                    // 解析失败可能只是一时的，不记住，下一个包再试
                    Err(e) => {
                        failed(&target, &e);
                        continue;
                    }
                };
                (target, address, payload)
            }
        };
        if let Err(e) = send(socket, dual, address, &payload).await {
            failed(&target, &e);
        }
        remember(&mut known, target, address);
    }
}

fn remember(
    known: &mut HashMap<Target, Option<SocketAddr>>,
    target: Target,
    address: Option<SocketAddr>,
) {
    if known.len() >= MAX_KNOWN {
        known.clear();
    }
    known.insert(target, address);
}

/// 发不出去就算丢包，与网络上丢了一样
async fn send(
    socket: &UdpSocket,
    dual: bool,
    target: Option<SocketAddr>,
    payload: &[u8],
) -> Result<(), DialError> {
    let mut target = target.ok_or(DialError::FORBIDDEN)?;
    if let (IpAddr::V4(ip), true) = (target.ip(), dual) {
        target.set_ip(ip.to_ipv6_mapped().into());
    }
    socket.send_to(payload, target).await?;
    Ok(())
}

/// 任何地址发来的包都转给客户端，打洞和游戏联机要靠这个
async fn to_client(
    client: &mut Outbound<'_>,
    socket: &UdpSocket,
    active: impl Fn(),
) -> io::Result<()> {
    loop {
        socket.readable().await.map_err(io::Error::other)?;
        let now = client.now();
        let (mut packet, mut out) = (Buffer::take(), Buffer::take());
        while out.len() < FLUSH {
            let space = packet.spare(MAX_DATAGRAM);
            match socket.try_recv_from(space) {
                Ok((len, source)) => {
                    let source = datagram_source(source);
                    // 长度字段只有 16 位，IPv6 的包加上来源地址可能超出
                    if source.len() + len <= MAX_DATAGRAM {
                        client
                            .encoder()
                            .datagram(&source, &space[..len], now, &mut out);
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(io::Error::other(format!("cannot receive: {e}"))),
            }
        }
        drop(packet);
        active();
        client.write(&out).await?;
    }
}
