//! 从外面测服务端：起真实进程，以客户端身份逐字节对话。
//!
//! `same` 里的每一条官方服务端也必须通过：
//! `SNELL_SERVER=<官方 snell-server 的路径> cargo test --test server same::`
//! `better` 是有意做得比官方好的地方，只测我们自己。
//!
//! 域名测试要监听 53 端口，需要 root。

mod better;
mod harness;
mod log;
mod same;

use harness::*;
use std::{path::PathBuf, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

/// 测试的目标都在本机，所以默认放开内网
async fn server() -> Server {
    server_with("").await
}

async fn server_with(options: &str) -> Server {
    match std::env::var_os("SNELL_SERVER") {
        Some(program) => Server::start(program.into(), options).await,
        None => ours(&format!("allow-private = true\n{options}")).await,
    }
}

async fn ours(options: &str) -> Server {
    Server::start(PathBuf::from(env!("CARGO_BIN_EXE_snell-rs")), options).await
}

struct Origin {
    listener: TcpListener,
    port: u16,
}

impl Origin {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        Self { listener, port }
    }

    fn request(&self, command: u8, data: &[u8]) -> Vec<u8> {
        [&connect(command, "127.0.0.1", self.port), data].concat()
    }

    async fn accept(&self) -> TcpStream {
        timeout(WAIT, self.listener.accept())
            .await
            .expect("the server did not contact the target")
            .unwrap()
            .0
    }

    async fn is_contacted(&self) -> bool {
        timeout(Duration::from_millis(500), self.listener.accept())
            .await
            .is_ok()
    }

    /// 发请求，并收下随请求带来的数据
    async fn open(&self, client: &mut Client, command: u8) -> TcpStream {
        client.send(&self.request(command, b"early")).await;
        let mut stream = self.accept().await;
        assert_eq!(read(&mut stream, 5).await, b"early");
        stream
    }
}

async fn read(stream: &mut TcpStream, len: usize) -> Vec<u8> {
    let mut data = vec![0; len];
    timeout(WAIT, stream.read_exact(&mut data))
        .await
        .expect("data did not arrive")
        .unwrap();
    data
}

/// 目标看到的结局：正常结束为 `Ok(0)`
async fn outcome(stream: &mut TcpStream) -> std::io::Result<usize> {
    timeout(WAIT, stream.read(&mut [0; 64]))
        .await
        .expect("the target saw no end")
}

fn reply(data: &[u8]) -> Got {
    Got::Data([&[0], data].concat())
}

fn failure(code: u8, message: &str) -> Got {
    Got::Data([&[2, code, message.len() as u8], message.as_bytes()].concat())
}

/// 发一串原始字节，返回多久之内没有任何动静
async fn silent_after(server: &Server, bytes: &[u8], wait: Duration) -> bool {
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    timeout(wait, stream.read(&mut [0; 64])).await.is_err()
}

/// 发给某个 IPv4 端口的 UDP 包
fn datagram(port: u16, payload: &[u8]) -> Vec<u8> {
    [&[1, 0, 4, 127, 0, 0, 1], &port.to_be_bytes()[..], payload].concat()
}

/// 按域名发的 UDP 包
fn named_datagram(name: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    [
        &[1, name.len() as u8],
        name.as_bytes(),
        &port.to_be_bytes(),
        payload,
    ]
    .concat()
}

async fn open_udp(server: &Server) -> (Client, UdpSocket, u16) {
    let mut client = server.connect().await;
    client.send(&[1, 6, 0]).await;
    assert_eq!(client.next().await, reply(b""));
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = origin.local_addr().unwrap().port();
    (client, origin, port)
}

async fn send_datagram(client: &mut Client, data: &[u8]) {
    let wire = client.encode_datagram(data);
    client.stream.write_all(&wire).await.unwrap();
}

/// 收一个 UDP 包；`None` 表示没等到
async fn receive(socket: &UdpSocket) -> Option<(Vec<u8>, std::net::SocketAddr)> {
    let mut data = vec![0; 65536];
    let (len, from) = timeout(Duration::from_secs(1), socket.recv_from(&mut data))
        .await
        .ok()?
        .unwrap();
    data.truncate(len);
    Some((data, from))
}

/// 供测试用的域名，都有 127.0.0.1：
/// - `dual.test` 还有 ::1
/// - `far.test` 还有一个本机没有路由可去的 IPv6 地址（要在没有 IPv6 默认路由的地方测）
/// - `mute.test` 查 IPv6 时没有回应
/// - `half.test` 没有 IPv6 地址，查 IPv4 时没有回应
/// - `late.test`、`later.test` 查 IPv4 时隔 1.1 秒才回应
/// - `typo.test` 查 IPv4 说不存在，查 IPv6 出错
/// - `far6.test` 还有一个去不了的 IPv6 地址
/// - `lost.test` 的 IPv6 地址去不了，查 IPv4 出错
/// - `flaky.test` 第一秒内查询都失败
/// - `heal.test` 第一秒内查 IPv4 失败，IPv6 地址去不了
///
/// 其余域名不存在
async fn dns() -> String {
    let ip = own_ip();
    let socket = UdpSocket::bind((ip, 53))
        .await
        .expect("needs to listen on port 53");
    tokio::spawn(async move {
        let mut data = [0; 512];
        let mut flaky_since = None;
        while let Ok((len, from)) = socket.recv_from(&mut data).await {
            // 头 12 字节，然后是域名，以 0 结尾，再是类型与类别
            let name_end = 12 + data[12..len].iter().position(|b| *b == 0).unwrap() + 1;
            let first_label = &data[13..13 + usize::from(data[12])].to_ascii_lowercase();
            let is_ipv6 = data[name_end + 1] == 28;
            let v6 = |text: &str| Some(text.parse::<std::net::Ipv6Addr>().unwrap());
            let (code, second) = match &first_label[..] {
                b"dual" => (0, v6("::1")),
                b"far" => (0, v6("2001:db8:dead::1")),
                b"four" | b"under_score" | b"-dash" => (0, None),
                b"mute" if is_ipv6 => continue,
                b"half" if !is_ipv6 => continue,
                b"mute" | b"half" => (0, None),
                b"late" | b"later" => {
                    let wait = if is_ipv6 { 0 } else { 1100 };
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                    (0, None)
                }
                b"typo" => (if is_ipv6 { 2 } else { 3 }, None),
                // 向多播地址建 TCP 连接，内核立刻说网络不可达
                b"lost" => (if is_ipv6 { 0 } else { 2 }, v6("ff0e::1")),
                // 广播地址：TCP 说网络不可达，UDP 说没有权限
                b"heal" if is_ipv6 => (0, v6("::ffff:255.255.255.255")),
                b"far6" => (0, v6("ff0e::1")),
                b"flaky" | b"heal" => {
                    let since = flaky_since.get_or_insert_with(std::time::Instant::now);
                    let failing = since.elapsed() < Duration::from_secs(1);
                    (if failing { 2 } else { 0 }, None)
                }
                _ => (3, None),
            };
            let address = match (code, is_ipv6, second) {
                (0, false, _) => Some(vec![127, 0, 0, 1]),
                (0, true, Some(ip)) => Some(ip.octets().to_vec()),
                _ => None,
            };
            let mut out = data[..name_end + 4].to_vec();
            out[2] = 0x81;
            out[3] = 0x80 | code;
            out[6..12].copy_from_slice(&[0, u8::from(address.is_some()), 0, 0, 0, 0]);
            if let Some(address) = address {
                // 指回域名、类型、类别、有效期 60 秒、长度
                out.extend([0xc0, 12, 0, data[name_end + 1], 0, 1, 0, 0, 0, 60, 0]);
                out.push(address.len() as u8);
                out.extend(address);
            }
            let _ = socket.send_to(&out, from).await;
        }
    });
    format!("dns = {ip}")
}

/// 目标不收上传、只发来 `partial` 就重置；返回客户端收到的内容与结局
async fn reset_during_upload(server: &Server, origin: &Origin, command: u8) -> (Vec<u8>, Got) {
    let mut client = server.connect().await;
    let mut target = origin.open(&mut client, command).await;
    target.write_all(b"partial").await.unwrap();
    // 多到收发缓冲都装不下
    let wire = client.encode(&vec![7; 12_000_000]);
    let reset = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        target.set_zero_linger().unwrap();
        drop(target);
    };
    tokio::join!(client.exchange(&wire), reset).0
}
