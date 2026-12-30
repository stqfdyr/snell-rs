//! 官方服务端也必须通过的行为。

use super::*;
use socket2::{Domain, Socket, Type};

/// 先后两个请求共用一条连接
#[tokio::test]
async fn reuses_connection_for_successive_requests() {
    let (server, origin) = (server().await, Origin::new().await);
    let mut client = server.connect().await;
    for _ in 0..3 {
        let mut target = origin.open(&mut client, 5).await;
        client.send(b"more").await;
        assert_eq!(read(&mut target, 4).await, b"more");
        target.write_all(b"hello").await.unwrap();
        assert_eq!(client.next().await, reply(b"hello"));
        drop(target);
        assert_eq!(client.next().await, Got::End);
        client.end().await;
    }
}

/// 命令 1在目标结束后断开
#[tokio::test]
async fn one_shot_closes_after_target_ends() {
    let (server, origin) = (server().await, Origin::new().await);
    let mut client = server.connect().await;
    let mut target = origin.open(&mut client, 1).await;
    target.write_all(b"hello").await.unwrap();
    drop(target);
    assert_eq!(client.next().await, reply(b"hello"));
    assert_eq!(client.next().await, Got::Closed);
}

/// 客户端先结束仍能收完
#[tokio::test]
async fn client_may_finish_first() {
    let (server, origin) = (server().await, Origin::new().await);
    for command in [1, 5] {
        let mut client = server.connect().await;
        let mut target = origin.open(&mut client, command).await;
        client.end().await;
        assert_eq!(outcome(&mut target).await.unwrap(), 0);
        target.write_all(b"after").await.unwrap();
        assert_eq!(client.next().await, reply(b"after"));
    }
}

/// 目标先结束仍能发完
#[tokio::test]
async fn target_may_finish_first() {
    let (server, origin) = (server().await, Origin::new().await);
    let mut client = server.connect().await;
    let mut target = origin.open(&mut client, 5).await;
    target.write_all(b"x").await.unwrap();
    target.shutdown().await.unwrap();
    assert_eq!(client.rest().await, (b"\0x".to_vec(), Got::End));
    client.send(b"more").await;
    assert_eq!(read(&mut target, 4).await, b"more");
    client.end().await;
    assert_eq!(outcome(&mut target).await.unwrap(), 0);
}

/// 目标异常断开时复用连接不当作正常结束
#[tokio::test]
async fn target_reset_is_not_a_clean_end() {
    let (server, origin) = (server().await, Origin::new().await);
    let mut client = server.connect().await;
    let mut target = origin.open(&mut client, 5).await;
    target.write_all(b"hello").await.unwrap();
    assert_eq!(client.next().await, reply(b"hello"));
    target.set_zero_linger().unwrap();
    drop(target);
    assert_eq!(client.next().await, Got::Closed);
}

/// 连接失败时说明原因
#[tokio::test]
async fn reports_why_connecting_failed() {
    let server = server_with(&dns().await).await;
    for command in [1, 5] {
        for (host, port, want) in [
            ("127.0.0.1", 1, failure(6, "connection refused")),
            ("missing.test", 80, failure(0x64, "DNS Failed")),
            ("", 80, failure(0x64, "DNS Failed")),
        ] {
            let mut client = server.connect().await;
            client.send(&connect(command, host, port)).await;
            assert_eq!(client.next().await, want);
            assert_eq!(client.next().await, Got::Closed);
        }
    }
}

/// 目标什么都没发就关闭
#[tokio::test]
async fn target_closes_without_sending() {
    let (server, origin) = (server().await, Origin::new().await);
    for (command, want) in [
        (1, failure(0xff, "end of file")),
        (5, failure(0x65, "Remote EOF")),
    ] {
        let mut client = server.connect().await;
        client.send(&origin.request(command, b"")).await;
        drop(origin.accept().await);
        assert_eq!(client.next().await, want);
        assert_eq!(client.next().await, Got::Closed);
    }
}

/// 域名按配置的服务器解析并遵守地址偏好
#[tokio::test]
async fn resolves_names_and_honours_ip_preference() {
    let v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = v4.local_addr().unwrap().port();
    let v6 = TcpListener::bind(("::1", port)).await.unwrap();
    for (preference, want) in [
        ("default", 6),
        ("prefer-ipv6", 6),
        ("prefer-ipv4", 4),
        ("ipv4-only", 4),
        ("ipv6-only", 6),
    ] {
        let server = server_with(&format!(
            "{}\ndns-ip-preference = {preference}",
            dns().await
        ))
        .await;
        let mut client = server.connect().await;
        client.send(&connect(5, "dual.test", port)).await;
        let accepted = timeout(WAIT, async {
            tokio::select! { _ = v4.accept() => 4, _ = v6.accept() => 6 }
        });
        assert_eq!(accepted.await.unwrap(), want, "{preference}");
    }
}

/// 不合主机名规则、但确实有人在用的域名，如带下划线的
#[tokio::test]
async fn resolves_unusual_names() {
    let (server, origin) = (server_with(&dns().await).await, Origin::new().await);
    for host in ["under_score.test", "-dash.test", "four.test."] {
        let mut client = server.connect().await;
        client.send(&connect(5, host, origin.port)).await;
        origin.accept().await;
    }
}

/// 首包随 SYN 一起到，客户端少等一个来回
#[tokio::test]
#[ignore = "needs the network namespace set up by tests/run.sh"]
async fn accepts_fast_open() {
    const MSG_FASTOPEN: i32 = 0x2000_0000;
    // 内核统计：收下过几条带数据的 SYN
    let count = || {
        let text = std::fs::read_to_string("/proc/net/netstat").unwrap();
        let mut rows = text.lines().filter(|line| line.starts_with("TcpExt:"));
        let (names, values) = (rows.next().unwrap(), rows.next().unwrap());
        let mut both = names.split(' ').zip(values.split(' '));
        let found = both.find(|(name, _)| *name == "TCPFastOpenPassive");
        found.unwrap().1.parse::<u32>().unwrap()
    };
    let (server, origin) = (server().await, Origin::new().await);
    let before = count();
    // 第一条连接只能拿到 cookie，第二条起才用得上
    for _ in 0..2 {
        let flight = server.connect().await.encode(&origin.request(5, b"early"));
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        socket
            .send_to_with_flags(&flight, &server.addr.into(), MSG_FASTOPEN)
            .unwrap();
        assert_eq!(read(&mut origin.accept().await, 5).await, b"early");
    }
    assert_eq!(count(), before + 1);
}

/// 应答心跳
#[tokio::test]
async fn answers_ping() {
    let server = server().await;
    let mut client = server.connect().await;
    client.send(&[1, 0, 0]).await;
    assert_eq!(client.next().await, Got::Data(vec![1]));
    assert_eq!(client.next().await, Got::Closed);
}

/// 首包逐字节到达
#[tokio::test]
async fn accepts_first_record_byte_by_byte() {
    let (server, origin) = (server().await, Origin::new().await);
    let mut client = server.connect().await;
    for byte in client.encode(&origin.request(5, b"early")) {
        client.stream.write_all(&[byte]).await.unwrap();
        tokio::task::yield_now().await;
    }
    assert_eq!(read(&mut origin.accept().await, 5).await, b"early");
}

/// 运行期间重放无效
#[tokio::test]
async fn rejects_replay_while_running() {
    let (server, origin) = (server().await, Origin::new().await);
    let flight = server.connect().await.encode(&origin.request(5, b"early"));
    // 先证明这份数据本身有效
    let mut first = TcpStream::connect(server.addr).await.unwrap();
    first.write_all(&flight).await.unwrap();
    origin.accept().await;
    let mut second = TcpStream::connect(server.addr).await.unwrap();
    second.write_all(&flight).await.unwrap();
    assert!(!origin.is_contacted().await);
}

/// 篡改的数据不会转给目标
#[tokio::test]
async fn never_forwards_tampered_data() {
    let (server, origin) = (server().await, Origin::new().await);
    let mut client = server.connect().await;
    let mut target = origin.open(&mut client, 5).await;
    let mut wire = client.encode(b"secret");
    *wire.last_mut().unwrap() ^= 1;
    client.stream.write_all(&wire).await.unwrap();
    assert!(matches!(outcome(&mut target).await, Ok(0) | Err(_)));
    assert_eq!(client.next().await, Got::Closed);
}

/// 大量数据双向同时传输不出错
///
/// 两个方向同时传，同一条连接上连续几次；不同 PSK 的整形方式不同，所以多试几个
#[tokio::test]
async fn bulk_transfer_both_ways_is_intact() {
    const LEN: usize = 6_000_000;
    let make =
        |seed: usize| -> Vec<u8> { (0..LEN).map(|i| (i * 31 + i / 251 + seed) as u8).collect() };
    let origin = Origin::new().await;
    for round in 0..6 {
        let server = server().await;
        let mut client = server.connect().await;
        for _ in 0..2 {
            let (up, down) = (make(round), make(round + 100));
            client.send(&origin.request(5, b"")).await;
            let (mut reader, mut writer) = origin.accept().await.into_split();
            let sender = tokio::spawn(async move { writer.write_all(&down).await.unwrap() });
            let receiver = tokio::spawn(async move {
                let mut all = Vec::new();
                reader.read_to_end(&mut all).await.unwrap();
                all
            });
            let mut wire = client.encode(&up);
            wire.extend(client.encode_end());
            let (got, end) = client.exchange(&wire).await;
            assert_eq!(end, Got::End);
            sender.await.unwrap();
            assert!(
                got[0] == 0 && got[1..] == make(round + 100),
                "download differs"
            );
            assert!(receiver.await.unwrap() == up, "upload differs");
        }
    }
}

/// UDP 往返与来源地址
#[tokio::test]
async fn udp_round_trip_with_source() {
    let server = server().await;
    let (mut client, origin, port) = open_udp(&server).await;
    for payload in [&b"abc"[..], &[7; 1400], &[9; 60000]] {
        send_datagram(&mut client, &datagram(port, payload)).await;
        let (data, from) = receive(&origin).await.expect("the target received nothing");
        assert_eq!(data, payload);
        origin.send_to(&data, from).await.unwrap();
        let mapped = std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets();
        assert_eq!(
            client.next().await,
            Got::Data([&[6], &mapped[..], &port.to_be_bytes(), payload].concat())
        );
    }
}

/// UDP 按域名发送
#[tokio::test]
async fn udp_to_domain_name() {
    let server = server_with(&dns().await).await;
    let (mut client, origin, port) = open_udp(&server).await;
    for payload in [b"one", b"two"] {
        send_datagram(&mut client, &named_datagram("four.test", port, payload)).await;
        assert_eq!(
            receive(&origin)
                .await
                .expect("the target received nothing")
                .0,
            payload
        );
    }
}

/// UDP 允许陌生来源且坏目标不影响会话
#[tokio::test]
async fn udp_accepts_strangers_and_survives_bad_targets() {
    let server = server_with(&dns().await).await;
    let (mut client, origin, port) = open_udp(&server).await;
    send_datagram(&mut client, &datagram(1, b"nobody")).await;
    send_datagram(&mut client, &named_datagram("missing.test", 80, b"x")).await;
    send_datagram(&mut client, &datagram(port, b"alive")).await;
    let (_, from) = receive(&origin).await.expect("the session ended");
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    stranger.send_to(b"hi", from).await.unwrap();
    let Got::Data(data) = client.next().await else {
        panic!("not forwarded")
    };
    assert_eq!(
        data[17..],
        [
            &stranger.local_addr().unwrap().port().to_be_bytes()[..],
            b"hi"
        ]
        .concat()
    );
}

/// 上传正堵着时目标重置，也不当作正常结束
///
/// 内核只报告一次重置，可能被上传的方向先得知，所以要多试几次
#[tokio::test]
async fn target_reset_during_upload_is_not_a_clean_end() {
    let (server, origin) = (server().await, Origin::new().await);
    for _ in 0..10 {
        let (data, end) = reset_during_upload(&server, &origin, 5).await;
        assert_eq!(data, b"\0partial");
        assert_ne!(end, Got::End);
    }
}
