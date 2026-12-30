//! 解析域名、挡掉内网、连接目标。

use crate::{
    config::{Config, Families},
    proto::{Host, Target},
};
use hickory_resolver::{
    TokioResolver,
    config::{LookupIpStrategy, NameServerConfig, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
    proto::rr::Name,
};
use socket2::{Domain, SockRef, Socket, TcpKeepalive, Type};
use std::{
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsFd,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    task::JoinSet,
    time::{sleep, timeout},
};

/// 从开始解析到连上的总时限
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 一个地址这么久没连上，就同时试下一个（RFC 8305 的建议值）
const NEXT_ATTEMPT: Duration = Duration::from_millis(250);

/// 连不上目标。代码和文字随错误应答发给客户端，取值与官方一致
#[derive(Debug)]
pub struct DialError {
    pub code: u8,
    pub message: &'static str,
}

impl DialError {
    const DNS: Self = Self {
        code: 0x64,
        message: "DNS Failed",
    };
    const FORBIDDEN: Self = Self {
        code: 0xff,
        message: "destination not allowed",
    };
}

impl From<io::Error> for DialError {
    fn from(error: io::Error) -> Self {
        let (code, message) = match error.kind() {
            ErrorKind::NetworkDown => (0x02, "network is down"),
            ErrorKind::NetworkUnreachable => (0x03, "network is unreachable"),
            ErrorKind::ConnectionReset => (0x04, "connection reset by peer"),
            ErrorKind::TimedOut => (0x05, "connection timed out"),
            ErrorKind::ConnectionRefused => (0x06, "connection refused"),
            ErrorKind::HostUnreachable => (0x08, "host is unreachable"),
            _ => (0xff, "Unknown error"),
        };
        Self { code, message }
    }
}

pub struct Dialer {
    resolver: TokioResolver,
    families: Families,
    allow_private: bool,
}

impl Dialer {
    pub fn new(config: &Config) -> Result<Self, String> {
        let provider = TokioRuntimeProvider::default();
        let mut builder = if config.dns.is_empty() {
            TokioResolver::builder(provider)
                .map_err(|e| format!("cannot read /etc/resolv.conf: {e}"))?
        } else {
            let servers = config
                .dns
                .iter()
                .map(|ip| NameServerConfig::udp_and_tcp(*ip))
                .collect();
            TokioResolver::builder_with_config(ResolverConfig::from_name_servers(servers), provider)
        };
        builder.options_mut().ip_strategy = match config.families {
            Families::PreferIpv4 => LookupIpStrategy::Ipv4AndIpv6,
            Families::PreferIpv6 => LookupIpStrategy::Ipv6AndIpv4,
            Families::OnlyIpv4 => LookupIpStrategy::Ipv4Only,
            Families::OnlyIpv6 => LookupIpStrategy::Ipv6Only,
        };
        let resolver = builder
            .build()
            .map_err(|e| format!("cannot set up DNS: {e}"))?;
        Ok(Self {
            resolver,
            families: config.families,
            allow_private: config.allow_private,
        })
    }

    pub async fn connect(&self, target: &Target) -> Result<TcpStream, DialError> {
        let attempt = async {
            let addresses = self.resolve(target).await?;
            Ok(race(addresses).await?)
        };
        let timed_out = |_| Err(io::Error::from(ErrorKind::TimedOut).into());
        timeout(CONNECT_TIMEOUT, attempt)
            .await
            .unwrap_or_else(timed_out)
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        self.allow_private || !(is_private(ip) || is_this_machine(ip))
    }

    /// 目标允许访问的地址，至少一个，按应该尝试的顺序
    pub async fn resolve(&self, target: &Target) -> Result<Vec<SocketAddr>, DialError> {
        let mut found: Vec<IpAddr> = match &target.host {
            Host::Ip(ip) => vec![*ip],
            Host::Name(name) => {
                let mut name = Name::from_utf8(name).map_err(|_| DialError::DNS)?;
                // 客户端给的都是完整域名，不套用 resolv.conf 里的 search
                name.set_fqdn(true);
                self.resolver
                    .lookup_ip(name)
                    .await
                    .map_err(|_| DialError::DNS)?
                    .iter()
                    .collect()
            }
        };
        if found.is_empty() {
            return Err(DialError::DNS);
        }
        found.retain(|ip| self.allows(*ip));
        if found.is_empty() {
            return Err(DialError::FORBIDDEN);
        }
        Ok(alternate(found, self.families)
            .map(|ip| SocketAddr::new(ip, target.port))
            .collect())
    }
}

/// 两族地址交替排列，这样一族不通时第二次尝试就换到另一族
fn alternate(found: Vec<IpAddr>, families: Families) -> impl Iterator<Item = IpAddr> {
    let ipv6_first = families == Families::PreferIpv6;
    let (first, second): (Vec<_>, Vec<_>) =
        found.into_iter().partition(|ip| ip.is_ipv6() == ipv6_first);
    let len = first.len().max(second.len());
    (0..len)
        .flat_map(move |i| [first.get(i).copied(), second.get(i).copied()])
        .flatten()
}

/// 依次开始尝试，用最先连上的
async fn race(addresses: Vec<SocketAddr>) -> io::Result<TcpStream> {
    if let [only] = addresses[..] {
        return connect(only).await;
    }
    let mut waiting = addresses.into_iter();
    let mut running = JoinSet::new();
    let mut failure: Option<io::Error> = None;
    loop {
        if let Some(address) = waiting.next() {
            running.spawn(connect(address));
        } else if running.is_empty() {
            return Err(failure.unwrap_or_else(|| ErrorKind::NotFound.into()));
        }
        tokio::select! {
            Some(done) = running.join_next() => match done.map_err(io::Error::other).flatten() {
                Ok(stream) => return Ok(stream),
                // 本机没有某一族网络时立刻得到“网络不可达”，它不说明目标的问题
                Err(e) if failure.as_ref().is_none_or(|f| f.kind() == ErrorKind::NetworkUnreachable) => {
                    failure = Some(e);
                }
                Err(_) => {}
            },
            () = sleep(NEXT_ATTEMPT), if waiting.len() > 0 => {}
        }
    }
}

async fn connect(address: SocketAddr) -> io::Result<TcpStream> {
    let stream = TcpStream::connect(address).await?;
    tune(&stream)?;
    Ok(stream)
}

/// 客户端与目标两侧的连接都这样设置。对端悄悄消失时，靠保活发现
pub fn tune<S: AsFd>(stream: &S) -> io::Result<()> {
    let minute = Duration::from_secs(60);
    let socket = SockRef::from(stream);
    socket.set_tcp_nodelay(true)?;
    let keepalive = TcpKeepalive::new()
        .with_time(minute * 2)
        .with_interval(minute)
        .with_retries(3);
    socket.set_tcp_keepalive(&keepalive)
}

/// 不属于公网的地址
fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => is_private_v4(ip),
        IpAddr::V6(ip) => {
            let head = ip.segments();
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                // NAT64 与 6to4 里嵌着 IPv4 地址
                || (head[..6] == [0x64, 0xff9b, 0, 0, 0, 0] && is_private_v4(embedded(ip, 12)))
                || (head[0] == 0x2002 && is_private_v4(embedded(ip, 2)))
        }
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 0
        || a >= 240
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || (a == 100 && b & 0xc0 == 64)
}

fn embedded(ip: Ipv6Addr, at: usize) -> Ipv4Addr {
    let all = ip.octets();
    Ipv4Addr::new(all[at], all[at + 1], all[at + 2], all[at + 3])
}

/// 是不是本机自己的地址，公网地址也算：从本机访问它会绕过防火墙。
/// 去本机地址时内核选的源地址就是它自己，问一下即可，不发包
fn is_this_machine(ip: IpAddr) -> bool {
    let address = SocketAddr::new(ip, 9);
    let ask = || {
        let socket = Socket::new(Domain::for_address(address), Type::DGRAM, None)?;
        socket.connect(&address.into())?;
        socket.local_addr()
    };
    ask().is_ok_and(|local| local.as_socket().is_some_and(|local| local.ip() == ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn recognises_private_addresses_in_every_disguise() {
        for text in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.31.0.1",
            "192.168.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:10.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
        ] {
            assert!(is_private(ip(text)), "{text}");
        }
        for text in [
            "1.1.1.1",
            "100.128.0.1",
            "172.32.0.1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::",
        ] {
            assert!(!is_private(ip(text)), "{text}");
        }
    }

    #[test]
    fn recognises_this_machine() {
        assert!(is_this_machine(ip("127.0.0.1")));
        assert!(!is_this_machine(ip("192.0.2.1")));
    }

    #[test]
    fn alternates_families() {
        let found = || ["1.0.0.1", "1.0.0.2", "1.0.0.3", "2::1"].map(ip).to_vec();
        let order = |families| alternate(found(), families).collect::<Vec<_>>();
        assert_eq!(
            order(Families::PreferIpv6),
            ["2::1", "1.0.0.1", "1.0.0.2", "1.0.0.3"].map(ip)
        );
        assert_eq!(
            order(Families::PreferIpv4),
            ["1.0.0.1", "2::1", "1.0.0.2", "1.0.0.3"].map(ip)
        );
    }
}
