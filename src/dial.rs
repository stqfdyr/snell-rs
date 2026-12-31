//! 解析域名、挡掉内网、连接目标。

use crate::{
    config::{Config, Families},
    proto::{Host, Target},
};
use hickory_resolver::{
    TokioResolver,
    config::{LookupIpStrategy, NameServerConfig, ResolverConfig},
    net::{NetError, runtime::TokioRuntimeProvider},
    proto::rr::Name,
};
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use std::{
    collections::VecDeque,
    fmt,
    io::{self, ErrorKind, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsFd,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};

/// 从开始解析到连上的总时限
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 一个地址这么久没连上，就同时试下一个（RFC 8305 的建议值）
const NEXT_ATTEMPT: Duration = Duration::from_millis(250);
/// 首选的一族后有结果时，另一族最多等它这么久（RFC 8305 的建议值）
const RESOLUTION_DELAY: Duration = Duration::from_millis(50);
/// 每族最多用这么多个地址，免得一个域名带几千个地址来拖住服务
const MAX_ADDRESSES: usize = 16;

/// 连不上目标。代码和文字随错误应答发给客户端，取值与官方一致
#[derive(Debug, PartialEq, Eq)]
pub struct DialError {
    pub code: u8,
    pub message: &'static str,
    /// 写进日志的原因，比发给客户端的文字具体
    detail: Option<String>,
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.detail.as_deref().unwrap_or(self.message))
    }
}

impl DialError {
    const DNS: Self = Self {
        code: 0x64,
        message: "DNS Failed",
        detail: None,
    };
    pub const FORBIDDEN: Self = Self {
        code: 0xff,
        message: "destination not allowed",
        detail: None,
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
        // 比如描述符用完，发给客户端的只是“未知错误”
        let detail = (code == 0xff).then(|| error.to_string());
        Self {
            code,
            message,
            detail,
        }
    }
}

pub struct Dialer {
    /// 每族地址一个，首选的在前
    resolvers: Vec<Arc<TokioResolver>>,
    /// 用来挡掉本机地址；`None` 表示允许访问内网和本机
    routes: Option<Routes>,
}

impl Dialer {
    pub fn new(config: &Config) -> Result<Self, String> {
        use LookupIpStrategy::{Ipv4Only, Ipv6Only};
        let families: &[_] = match config.families {
            Families::PreferIpv4 => &[Ipv4Only, Ipv6Only],
            Families::PreferIpv6 => &[Ipv6Only, Ipv4Only],
            Families::OnlyIpv4 => &[Ipv4Only],
            Families::OnlyIpv6 => &[Ipv6Only],
        };
        let resolvers = families.iter().map(|family| resolver(&config.dns, *family));
        let routes = if config.allow_private {
            None
        } else {
            let routes = Routes::open();
            Some(routes.map_err(|e| format!("cannot query the routing table: {e}"))?)
        };
        Ok(Self {
            resolvers: resolvers.collect::<Result<_, _>>()?,
            routes,
        })
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        // 问不出结果就当作不允许
        let outside = |routes: &Routes| !is_private(ip) && routes.leads_out(ip).unwrap_or(false);
        self.routes.as_ref().is_none_or(outside)
    }

    pub async fn connect(&self, target: &Target) -> Result<TcpStream, DialError> {
        match &target.host {
            Host::Ip(ip) if !self.allows(*ip) => Err(DialError::FORBIDDEN),
            Host::Ip(ip) => {
                let attempt = connect(SocketAddr::new(*ip, target.port));
                let result = timeout(CONNECT_TIMEOUT, attempt).await;
                Ok(result.unwrap_or_else(|_| Err(ErrorKind::TimedOut.into()))?)
            }
            Host::Name(name) => self.race(self.look_up(name)?, target.port).await,
        }
    }

    /// 依次开始尝试各个地址，用最先连上的
    async fn race(&self, mut found: Lookup<'_>, port: u16) -> Result<TcpStream, DialError> {
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let mut next_attempt = Instant::now();
        let mut running = JoinSet::new();
        let mut more = true;
        let mut failure: Option<io::Error> = None;
        while more || !running.is_empty() {
            let next = async {
                sleep_until(next_attempt).await;
                found.next().await
            };
            tokio::select! {
                Some(done) = running.join_next() => match done.map_err(io::Error::other).flatten() {
                    Ok(stream) => return Ok(stream),
                    Err(e) => {
                        if failure.as_ref().is_none_or(is_local) {
                            failure = Some(e);
                        }
                        next_attempt = Instant::now();
                    }
                },
                ip = next, if more => match ip {
                    Some(ip) => {
                        running.spawn(connect(SocketAddr::new(ip, port)));
                        next_attempt = Instant::now() + NEXT_ATTEMPT;
                    }
                    None => more = false,
                },
                () = sleep_until(deadline) => {
                    if !running.is_empty() {
                        failure = failure.filter(|e| !is_local(e)).or(Some(ErrorKind::TimedOut.into()));
                    }
                    break;
                }
            }
        }
        let Some(e) = failure else {
            return Err(found.failure());
        };
        // 只试过本机去不了的地址时，真正的原因可能是另一族没有查到
        let detail = found
            .trouble()
            .filter(|_| is_local(&e))
            .map(|why| format!("{e}, {why}"));
        let mut error = DialError::from(e);
        error.detail = detail.or(error.detail);
        Err(error)
    }

    /// 给 UDP 用的一个地址。UDP 发出去没有回音，不能像 TCP 那样换着试，
    /// 只能先看本机有没有去那里的路由
    pub async fn resolve(&self, target: &Target) -> Result<SocketAddr, DialError> {
        let mut found = match &target.host {
            Host::Ip(ip) if !self.allows(*ip) => return Err(DialError::FORBIDDEN),
            Host::Ip(ip) => return Ok(SocketAddr::new(*ip, target.port)),
            Host::Name(name) => self.look_up(name)?,
        };
        let mut last = None;
        while let Some(ip) = found.next().await {
            let address = SocketAddr::new(ip, target.port);
            if has_route(address) {
                return Ok(address);
            }
            last = Some(address);
        }
        match (last, found.trouble()) {
            (Some(address), None) => Ok(address),
            // 能去的地址可能在没查到的那一族里，不能让整个会话都用这一个
            (Some(_), Some(why)) => Err(DialError {
                detail: Some(format!("no route to its address, {why}")),
                ..DialError::DNS
            }),
            (None, _) => Err(found.failure()),
        }
    }

    fn look_up(&self, name: &str) -> Result<Lookup<'_>, DialError> {
        // 照原样去查。按主机名规则检查会拒掉真实在用的域名，如中间带下划线的。
        // 这样得到的是完整域名，不会套用 resolv.conf 里的 search
        let labels = name.strip_suffix('.').unwrap_or(name).split('.');
        let name = Name::from_labels(labels.map(str::as_bytes)).map_err(|_| DialError {
            detail: Some("not a valid name".into()),
            ..DialError::DNS
        })?;
        let mut running = JoinSet::new();
        for (family, resolver) in self.resolvers.iter().enumerate() {
            let (resolver, name) = (resolver.clone(), name.clone());
            running.spawn(async move {
                let answer = resolver.lookup_ip(name).await;
                let all = answer.map(|all| all.iter().take(MAX_ADDRESSES).collect());
                (family, all)
            });
        }
        Ok(Lookup {
            dialer: self,
            running,
            ready: Default::default(),
            turn: 0,
            patience: None,
            exists: false,
            trouble: None,
        })
    }
}

fn resolver(dns: &[IpAddr], family: LookupIpStrategy) -> Result<Arc<TokioResolver>, String> {
    let provider = TokioRuntimeProvider::default();
    let mut builder = if dns.is_empty() {
        TokioResolver::builder(provider)
            .map_err(|e| format!("cannot read /etc/resolv.conf: {e}"))?
    } else {
        let servers = dns.iter().map(|ip| NameServerConfig::udp_and_tcp(*ip));
        let config = ResolverConfig::from_name_servers(servers.collect());
        TokioResolver::builder_with_config(config, provider)
    };
    builder.options_mut().ip_strategy = family;
    let resolver = builder.build();
    Ok(Arc::new(
        resolver.map_err(|e| format!("cannot set up DNS: {e}"))?,
    ))
}

/// 一个域名的解析。两族地址分开查，这样一族没有回应时不耽误另一族
struct Lookup<'a> {
    dialer: &'a Dialer,
    running: JoinSet<(usize, Result<Vec<IpAddr>, NetError>)>,
    /// 允许访问、还没取走的地址，下标 0 是首选的一族
    ready: [VecDeque<IpAddr>; 2],
    /// 下一个该取哪一族。两族交替，一族不通时第二次尝试就换到另一族
    turn: usize,
    /// 第一族有结果后，等另一族等到这时
    patience: Option<Instant>,
    /// 域名有地址，不管允不允许访问
    exists: bool,
    /// 查询失败的原因。两族都失败时，留更能说明问题的那个
    trouble: Option<NetError>,
}

impl Lookup<'_> {
    /// 下一个该试的地址；`None` 表示没有了。中途取消不会丢地址
    async fn next(&mut self) -> Option<IpAddr> {
        loop {
            if let Some(ip) = self.ready[self.turn].pop_front() {
                self.turn ^= 1;
                return Some(ip);
            }
            let done = self.running.is_empty();
            let other = &mut self.ready[self.turn ^ 1];
            if done || self.patience.is_some_and(|until| until <= Instant::now()) {
                if let Some(ip) = other.pop_front() {
                    return Some(ip);
                }
                if done {
                    return None;
                }
            }
            let patience = self.patience.filter(|_| !other.is_empty());
            tokio::select! {
                Some(done) = self.running.join_next() => {
                    if let Ok((family, all)) = done {
                        self.add(family, all);
                    }
                }
                () = sleep_until(patience.unwrap_or_else(Instant::now)), if patience.is_some() => {}
            }
        }
    }

    fn add(&mut self, family: usize, answer: Result<Vec<IpAddr>, NetError>) {
        self.patience
            .get_or_insert_with(|| Instant::now() + RESOLUTION_DELAY);
        let all = answer.unwrap_or_else(|e| {
            // 域名不存在是对两族说的，最确定；“没有这种地址”很平常，不如另一族的故障要紧
            let weight = |e: &NetError| (e.is_nx_domain(), !e.is_no_records_found());
            if self
                .trouble
                .as_ref()
                .is_none_or(|old| weight(&e) > weight(old))
            {
                self.trouble = Some(e);
            }
            Vec::new()
        });
        self.exists |= !all.is_empty();
        let all = all.into_iter().map(|ip| ip.to_canonical());
        self.ready[family].extend(all.filter(|ip| self.dialer.allows(*ip)));
    }

    /// 一个能试的地址都没有时，是什么原因
    fn failure(&self) -> DialError {
        if self.exists {
            return DialError::FORBIDDEN;
        }
        let why = self.trouble();
        DialError {
            detail: Some(why.unwrap_or_else(|| "the name has no address".into())),
            ..DialError::DNS
        }
    }

    /// 没有查全是什么原因；两族都有了答复就是 `None`
    fn trouble(&self) -> Option<String> {
        match &self.trouble {
            Some(e) if e.is_nx_domain() => Some("no such name".into()),
            Some(e) if !e.is_no_records_found() => Some(format!("DNS failed: {e}")),
            _ if !self.running.is_empty() => Some("no answer from DNS".into()),
            _ => None,
        }
    }
}

/// 本机没有这一族网络时立刻得到的错误，不说明目标的问题
fn is_local(error: &io::Error) -> bool {
    use ErrorKind::{AddrNotAvailable, NetworkDown, NetworkUnreachable};
    matches!(
        error.kind(),
        AddrNotAvailable | NetworkDown | NetworkUnreachable
    ) || error.raw_os_error() == Some(libc::EAFNOSUPPORT)
}

async fn connect(address: SocketAddr) -> io::Result<TcpStream> {
    let stream = TcpStream::connect(address).await?;
    tune(&stream)?;
    Ok(stream)
}

/// 客户端与目标两侧的连接都这样设置。对端悄悄消失时，靠保活发现；
/// 空闲一分钟就探测，与官方一致，免得途中的 NAT 忘掉这条连接
pub fn tune<S: AsFd>(stream: &S) -> io::Result<()> {
    let minute = Duration::from_secs(60);
    let socket = SockRef::from(stream);
    socket.set_tcp_nodelay(true)?;
    let keepalive = TcpKeepalive::new()
        .with_time(minute)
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
                // 已废弃的站内地址
                || head[0] & 0xffc0 == 0xfec0
                // 只供内部使用的 NAT64 前缀（RFC 8215）
                || head[..3] == [0x64, 0xff9b, 1]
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
        || (a == 198 && b & 0xfe == 18)
        || ip.octets()[..3] == [192, 0, 0]
}

fn embedded(ip: Ipv6Addr, at: usize) -> Ipv4Addr {
    let all = ip.octets();
    Ipv4Addr::new(all[at], all[at + 1], all[at + 2], all[at + 3])
}

fn has_route(address: SocketAddr) -> bool {
    let any: IpAddr = if address.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    // UDP 的 connect 只查路由，不发包
    std::net::UdpSocket::bind((any, 0)).is_ok_and(|socket| socket.connect(address).is_ok())
}

/// 向内核查路由，用来认出本机自己的地址。公网地址也要认：从本机访问它会绕过防火墙。
/// 只看网卡上的地址不够，整段路由到本机的地址不会列在那里
struct Routes(Socket);

impl Routes {
    fn open() -> io::Result<Self> {
        Socket::new(
            Domain::from(libc::AF_NETLINK),
            Type::RAW.nonblocking(),
            Some(Protocol::from(libc::NETLINK_ROUTE)),
        )
        .map(Self)
    }

    /// 发往 `ip` 的包会不会离开本机。格式见 rtnetlink(7)
    fn leads_out(&self, ip: IpAddr) -> io::Result<bool> {
        let (family, address) = match ip {
            IpAddr::V4(ip) => (libc::AF_INET, ip.octets().to_vec()),
            IpAddr::V6(ip) => (libc::AF_INET6, ip.octets().to_vec()),
        };
        let attribute = 4 + address.len();
        let mut request = Vec::new();
        request.extend((28 + attribute as u32).to_ne_bytes());
        request.extend(libc::RTM_GETROUTE.to_ne_bytes());
        request.extend((libc::NLM_F_REQUEST as u16).to_ne_bytes());
        request.extend([0; 8]);
        request.extend([family as u8, address.len() as u8 * 8]);
        request.extend([0; 10]);
        request.extend((attribute as u16).to_ne_bytes());
        request.extend(libc::RTA_DST.to_ne_bytes());
        request.extend(address);
        self.0.send(&request)?;

        // 内核在 send 里就答好了，不会等
        let mut answer = [0; 1024];
        let len = (&self.0).read(&mut answer)?;
        if len < 24 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        if u16::from_ne_bytes([answer[4], answer[5]]) == libc::RTM_NEWROUTE {
            return Ok(answer[23] == libc::RTN_UNICAST);
        }
        // 去不了的地址放过去，让连接时报出真正的原因
        let [a, b, c, d] = [16, 17, 18, 19].map(|i| answer[i]);
        let error = -i32::from_ne_bytes([a, b, c, d]);
        Ok([libc::ENETUNREACH, libc::EHOSTUNREACH].contains(&error))
    }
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
            "198.18.0.1",
            "198.19.255.255",
            "192.0.0.192",
            "64:ff9b:1::7f00:1",
            "fec0::1",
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
            "198.20.0.1",
            "192.0.1.1",
        ] {
            assert!(!is_private(ip(text)), "{text}");
        }
    }

    #[test]
    fn local_errors_do_not_blame_the_target() {
        for kind in [
            ErrorKind::AddrNotAvailable,
            ErrorKind::NetworkDown,
            ErrorKind::NetworkUnreachable,
        ] {
            assert!(is_local(&io::Error::from(kind)), "{kind:?}");
        }
        assert!(is_local(&io::Error::from_raw_os_error(libc::EAFNOSUPPORT)));
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::HostUnreachable,
            ErrorKind::TimedOut,
        ] {
            assert!(!is_local(&io::Error::from(kind)), "{kind:?}");
        }
    }

    #[test]
    fn recognises_this_machine() {
        let routes = Routes::open().unwrap();
        for text in ["127.0.0.1", "127.1.2.3", "::1"] {
            assert!(!routes.leads_out(ip(text)).unwrap(), "{text}");
        }
        assert!(routes.leads_out(ip("192.0.2.1")).unwrap());
    }

    fn dialer(families: &str) -> Dialer {
        let config = format!(
            "[snell-server]\nlisten = 0.0.0.0:1\npsk = 0123456789ab\n\
             dns = 127.0.0.1\ndns-ip-preference = {families}\nallow-private = true"
        );
        Dialer::new(&Config::parse(&config).unwrap_or_else(|e| panic!("{e}"))).unwrap()
    }

    /// 两族各自的结果，以及多久之后得到
    async fn order(answers: [(u64, &[&str]); 2]) -> (Vec<IpAddr>, Duration) {
        let dialer = dialer("prefer-ipv6");
        let mut found = dialer.look_up("unused.test").unwrap();
        found.running = JoinSet::new();
        for (family, (millis, all)) in answers.into_iter().enumerate() {
            let all = all.iter().map(|text| ip(text)).collect();
            found.running.spawn(async move {
                tokio::time::sleep(Duration::from_millis(millis)).await;
                (family, Ok(all))
            });
        }
        let start = Instant::now();
        let mut order = Vec::from_iter(found.next().await);
        let first = start.elapsed();
        while let Some(ip) = found.next().await {
            order.push(ip);
        }
        (order, first)
    }

    #[tokio::test(start_paused = true)]
    async fn alternates_families_without_waiting_for_a_slow_one() {
        let millis = Duration::from_millis;
        let four: &[&str] = &["1.0.0.1", "1.0.0.2", "1.0.0.3"];
        // 几乎同时有结果：首选的一族在前，两族交替
        let (all, first) = order([(20, &["2::1"]), (0, four)]).await;
        assert_eq!(all, ["2::1", "1.0.0.1", "1.0.0.2", "1.0.0.3"].map(ip));
        assert!(first < millis(30));
        // 首选的一族迟迟没有回应：不等它，但它的结果后来仍然用得上
        let (all, first) = order([(9000, &["2::1"]), (10, four)]).await;
        assert_eq!(all, ["1.0.0.1", "1.0.0.2", "1.0.0.3", "2::1"].map(ip));
        assert!(first < millis(70));
        let (all, _) = order([(0, &[]), (0, &[])]).await;
        assert!(all.is_empty());
    }
}
