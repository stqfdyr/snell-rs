//! 记录里装的内容：请求、应答和 UDP 包。

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

/// 应答的第一个字节：已连上目标，后面是数据
pub const REPLY_TUNNEL: u8 = 0;
pub const REPLY_PONG: u8 = 1;
const REPLY_ERROR: u8 = 2;

const REQUEST_VERSION: u8 = 1;
const IPV4: u8 = 4;
const IPV6: u8 = 6;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    Ip(IpAddr),
    Name(String),
}

impl Host {
    /// 地址也可能以文本形式给出
    fn parse(text: &[u8]) -> Option<Self> {
        let text = str::from_utf8(text).ok()?;
        Some(match text.parse::<IpAddr>() {
            Ok(ip) => Self::Ip(ip.to_canonical()),
            Err(_) => Self::Name(text.to_owned()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}

/// 写日志用。域名是客户端给的，换行之类要转义，免得冒充别的行
impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(ip) => SocketAddr::new(*ip, self.port).fmt(f),
            Host::Name(name) => write!(f, "{}:{}", name.escape_debug(), self.port),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Request<'a> {
    Ping,
    /// `data` 是随请求一起来的数据
    Connect {
        reuse: bool,
        target: Target,
        data: &'a [u8],
    },
    Udp,
}

impl<'a> Request<'a> {
    /// 请求必须完整地在一条记录里
    pub fn parse(record: &'a [u8]) -> Option<Self> {
        let (&[version, command], rest) = record.split_first_chunk()?;
        if version != REQUEST_VERSION {
            return None;
        }
        if command == 0 {
            return Some(Self::Ping);
        }
        let (_client_id, rest) = prefixed(rest)?;
        match command {
            1 | 5 => {
                let (host, rest) = prefixed(rest)?;
                let (port, data) = rest.split_first_chunk()?;
                let target = Target {
                    host: Host::parse(host)?,
                    port: u16::from_be_bytes(*port),
                };
                Some(Self::Connect {
                    reuse: command == 5,
                    target,
                    data,
                })
            }
            // UDP 包从下一条记录开始。同一条里还有内容时官方会断开，这里忽略：没有客户端这样发
            6 => Some(Self::Udp),
            _ => None,
        }
    }
}

/// 客户端发来的一个 UDP 包
#[derive(Debug, PartialEq, Eq)]
pub struct Datagram<'a> {
    pub target: Target,
    pub payload: &'a [u8],
}

impl<'a> Datagram<'a> {
    pub fn parse(record: &'a [u8]) -> Option<Self> {
        let rest = record.strip_prefix(&[1])?;
        let (host, rest) = match rest {
            [0, IPV4, rest @ ..] => {
                let (ip, rest) = rest.split_first_chunk::<4>()?;
                (Host::Ip(Ipv4Addr::from(*ip).into()), rest)
            }
            [0, IPV6, rest @ ..] => {
                let (ip, rest) = rest.split_first_chunk::<16>()?;
                (
                    Host::Ip(IpAddr::from(Ipv6Addr::from(*ip)).to_canonical()),
                    rest,
                )
            }
            // 0 之后必须是上面两种地址类型
            [0, ..] => return None,
            _ => {
                let (host, rest) = prefixed(rest)?;
                (Host::parse(host)?, rest)
            }
        };
        let (port, payload) = rest.split_first_chunk()?;
        Some(Self {
            target: Target {
                host,
                port: u16::from_be_bytes(*port),
            },
            payload,
        })
    }
}

/// 发回客户端的 UDP 包前面的来源地址。与官方一致，IPv4 也写成映射的 IPv6 形式
pub fn datagram_source(source: SocketAddr) -> [u8; 19] {
    let ip = match source.ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    let mut out = [IPV6; 19];
    out[1..17].copy_from_slice(&ip.octets());
    out[17..].copy_from_slice(&source.port().to_be_bytes());
    out
}

/// 错误应答；`message` 不超过 255 字节
pub fn error_reply(code: u8, message: &str) -> Vec<u8> {
    let len = u8::try_from(message.len()).expect("error messages are short");
    [&[REPLY_ERROR, code, len], message.as_bytes()].concat()
}

/// 一个字节的长度，后跟内容
fn prefixed(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&len, rest) = input.split_first()?;
    rest.split_at_checked(len.into())
}
