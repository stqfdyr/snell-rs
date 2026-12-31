//! 日志：真出一次问题，核对写下来的那一行；以及写日志不会拖累服务。

use super::*;
use socket2::{Domain, Socket, Type};

async fn started(options: &str, log: Log) -> Server {
    let program = PathBuf::from(env!("CARGO_BIN_EXE_snell-rs"));
    Server::start_as(program, options, None, log).await
}

/// 允许访问内网，能解析测试用的域名
async fn verbose() -> Server {
    let options = format!("allow-private = true\n{}", dns().await);
    started(&options, Log::Kept(true)).await
}

#[tokio::test]
async fn says_why_a_target_was_not_reached() {
    let server = verbose().await;
    for (host, why) in [
        ("missing.test", "no such name"),
        ("typo.test", "no such name"),
        ("a..test", "not a valid name"),
        ("flaky.test", "DNS failed"),
        // 一族说没有、另一族不回应时，不能说成域名没有地址
        ("half.test", "no answer from DNS"),
        (
            "lost.test",
            "Network is unreachable (os error 101), DNS failed",
        ),
        ("127.0.0.1", "connection refused"),
    ] {
        let mut client = server.connect().await;
        client.send(&connect(5, host, 1)).await;
        client.next_within(Duration::from_secs(12)).await;
        let line = format!("cannot connect to {host}:1: {why}");
        server.logged(&[&line]).await;
    }
    let (server, origin) = (verbose().await, Origin::new().await);
    let mut client = server.connect().await;
    client.send(&connect(5, "late.test", origin.port)).await;
    server
        .logged(&["slow to connect to late.test", ": 1."])
        .await;
    // 客户端没等到结果就走了，照样要写明是哪个网站、为什么
    let mut client = server.connect().await;
    client.send(&connect(5, "later.test", 1)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    client.stream.set_zero_linger().unwrap();
    drop(client);
    let line = "cannot connect to later.test:1: connection refused";
    server.logged(&[line]).await;
}

#[tokio::test]
async fn says_which_side_broke_a_transfer() {
    let (server, origin) = (verbose().await, Origin::new().await);
    let name = format!("127.0.0.1:{}: ", origin.port);
    for command in [1, 5] {
        for side in ["client", "target"] {
            let mut client = server.connect().await;
            let peer = client.stream.local_addr().unwrap().to_string();
            let mut target = origin.open(&mut client, command).await;
            target.write_all(b"answer").await.unwrap();
            assert_eq!(client.next().await, reply(b"answer"));
            let broken = if side == "client" {
                client.stream
            } else {
                target
            };
            broken.set_zero_linger().unwrap();
            drop(broken);
            let side = format!("{side} side: Connection reset");
            server
                .logged(&[&peer, &name, &side, "5 bytes up, 6 down"])
                .await;
        }
    }
    let mut client = server.connect().await;
    drop(origin.open(&mut client, 5).await);
    server.logged(&[&name, "closed without answering"]).await;
    let mut client = server.connect().await;
    let mut target = origin.open(&mut client, 5).await;
    client.end().await;
    assert_eq!(outcome(&mut target).await.unwrap(), 0);
    drop(target);
    server.logged(&[&name, "no answer before the client"]).await;
}

#[tokio::test]
async fn says_why_udp_was_not_sent() {
    let server = verbose().await;
    let (mut client, ..) = open_udp(&server).await;
    // 会话还开着就要写，同一个目标只写一次
    for _ in 0..3 {
        send_datagram(&mut client, &named_datagram("missing.test", 53, b"x")).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    server
        .logged(&["udp to missing.test:53 failed: no such name"])
        .await;
    assert_eq!(server.log().matches("missing.test").count(), 1);
    send_datagram(&mut client, &named_datagram("late.test", 53, b"x")).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(client);
    server
        .logged(&["udp to late.test:53 failed: the client left"])
        .await;

    // 一个会话里失败再多，也挤不掉 TCP 的
    let (mut client, ..) = open_udp(&server).await;
    for i in 0..70 {
        let data = named_datagram(&format!("missing{i}.test"), 53, b"x");
        send_datagram(&mut client, &data).await;
    }
    server.logged(&["too many UDP failures"]).await;
    let mut client = server.connect().await;
    client.send(&connect(5, "127.0.0.1", 1)).await;
    server.logged(&["cannot connect to 127.0.0.1:1"]).await;
}

/// 认出来马上写，不等对方断开；再多也只写有限的几行
#[tokio::test]
async fn names_probes_at_once_without_flooding() {
    let (server, origin) = (verbose().await, Origin::new().await);
    let replay = server.connect().await.encode(&origin.request(5, b""));
    let malformed = server.connect().await.encode(&[1, 9, 0]);
    let mut damaged = server.connect().await.encode(&origin.request(5, b""));
    *damaged.last_mut().unwrap() ^= 1;
    // 只连一下就走的再多，也挤不掉后面要紧的
    for _ in 0..50 {
        drop(TcpStream::connect(server.addr).await.unwrap());
    }
    server
        .logged(&["too many connections without the key"])
        .await;
    let mut open = Vec::new();
    for bytes in [
        &replay[..],
        &replay,
        &malformed,
        &damaged,
        &random::<2000>(),
    ] {
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        stream.write_all(bytes).await.unwrap();
        open.push(stream);
        // 两次重放要分出先后
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for why in ["replay", "malformed", "damaged"] {
        server
            .logged(&["refused, though the key is right: ", why])
            .await;
    }
    assert_eq!(server.log().matches("refused: closed").count(), 10);
}

/// 正常的请求从不写；不加 -v 时，出错的也不写
#[tokio::test]
async fn names_nobody_without_need() {
    for verbose in [true, false] {
        let server = started("allow-private = true", Log::Kept(verbose)).await;
        let origin = Origin::new().await;
        let mut client = server.connect().await;
        let mut target = origin.open(&mut client, 5).await;
        target.write_all(b"answer").await.unwrap();
        client.next().await;
        if !verbose {
            target.set_zero_linger().unwrap();
        }
        drop(target);
        client.end().await;
        client.next().await;
        // 空着等下一个请求时断开，也不算出错
        let peer = client.stream.local_addr().unwrap().to_string();
        client.stream.set_zero_linger().unwrap();
        drop(client);
        tokio::time::sleep(Duration::from_millis(300)).await;
        for name in [format!(":{}", origin.port), peer] {
            assert!(!server.log().contains(&name), "{}", server.log());
        }
    }
}

/// 收日志的程序卡住时，丢日志，不停服务
#[tokio::test]
async fn keeps_working_when_nobody_reads_the_log() {
    let server = started("allow-private = true", Log::Full).await;
    let origin = Origin::new().await;
    origin.open(&mut server.connect().await, 5).await;
}

/// 描述符用完时每秒失败十次，只说一次
#[tokio::test]
async fn reports_running_out_of_files_once() {
    let program = PathBuf::from(env!("CARGO_BIN_EXE_snell-rs"));
    let server = Server::start_as(program, "", Some(40), Log::Kept(false)).await;
    let mut held = Vec::new();
    for _ in 0..50 {
        // 没有密钥的连接占不满描述符，超出的会被挤掉
        let mut client = server.connect().await;
        client.send(&[1, 6, 0]).await;
        held.push(client);
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(server.log().matches("cannot accept").count(), 1);
}

/// 有一族去不了时，说的仍然是另一族的情况
#[tokio::test]
async fn blames_the_family_that_can_be_reached() {
    let server = verbose().await;
    // 等着接受的已经满了，再来的 SYN 没有回应
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    let any: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    socket.bind(&any.into()).unwrap();
    socket.listen(0).unwrap();
    let full = socket.local_addr().unwrap().as_socket().unwrap();
    let _held = TcpStream::connect(full).await.unwrap();
    let mut client = server.connect().await;
    client.send(&connect(5, "far6.test", full.port())).await;
    let got = client.next_within(Duration::from_secs(12)).await;
    assert_eq!(got, failure(0x05, "connection timed out"));
}

/// 一时查不到 IPv4，不能让整个会话都用去不了的 IPv6
#[tokio::test]
async fn udp_recovers_when_dns_does() {
    let server = verbose().await;
    let (mut client, origin, port) = open_udp(&server).await;
    let data = named_datagram("heal.test", port, b"x");
    send_datagram(&mut client, &data).await;
    server
        .logged(&["no route to its address, DNS failed"])
        .await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    send_datagram(&mut client, &data).await;
    assert!(receive(&origin).await.is_some());
}

/// 复用的连接断在请求中间，说明有请求受了影响
#[tokio::test]
async fn reports_a_request_cut_in_half() {
    let (server, origin) = (verbose().await, Origin::new().await);
    let mut client = server.connect().await;
    let mut target = origin.open(&mut client, 5).await;
    target.write_all(b"answer").await.unwrap();
    drop(target);
    assert_eq!(client.next().await, reply(b"answer"));
    client.next().await;
    client.end().await;
    let next = client.encode(&origin.request(5, b""));
    client
        .stream
        .write_all(&next[..next.len() - 1])
        .await
        .unwrap();
    drop(client);
    server.logged(&["in the middle of a request"]).await;
}
