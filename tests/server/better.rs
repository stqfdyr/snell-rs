//! 有意做得比官方好的地方。每条写明官方 6.0.0 的实测表现。

use super::*;

/// 重启后重放仍然无效
///
/// 官方：重启后同一份数据会再次连上目标
#[tokio::test]
async fn rejects_replay_after_restart() {
    let (mut server, origin) = (ours("allow-private = true").await, Origin::new().await);
    let flight = server.connect().await.encode(&origin.request(5, b"early"));
    assert!(silent_after(&server, &flight, Duration::from_millis(100)).await);
    origin.accept().await;
    server.restart().await;
    assert!(silent_after(&server, &flight, Duration::from_millis(500)).await);
    assert!(!origin.is_contacted().await);
}

/// 没有密钥的人看不出任何区别
///
/// 官方：刚收够第一个记录头就断开，由此能测出它在等多少字节
#[tokio::test]
async fn probes_without_key_all_look_alike() {
    let (server, origin) = (ours("allow-private = true").await, Origin::new().await);
    let quiet = Duration::from_secs(1);
    let mut cases: Vec<Vec<u8>> = [1, 100, 200, 400, 5000]
        .map(|len| random::<5000>()[..len].to_vec())
        .into();
    // 有密钥才造得出的坏数据，以及重放，也归入同一种表现
    for bad in [&[2, 5, 0][..], &[1, 9, 0], &[1, 5, 0, 200, 1]] {
        cases.push(server.connect().await.encode(bad));
    }
    cases.push(server.connect().await.encode_end());
    let flight = server.connect().await.encode(&origin.request(5, b""));
    assert!(silent_after(&server, &flight, Duration::from_millis(100)).await);
    cases.push(flight);
    for bytes in cases {
        assert!(
            silent_after(&server, &bytes, quiet).await,
            "{} bytes",
            bytes.len()
        );
    }
}

/// 未认证的连接在时限内断开
///
/// 官方：固定 10 秒
#[tokio::test]
async fn unauthenticated_connections_time_out() {
    let server = ours("").await;
    for bytes in [vec![1; 10], random::<2000>().to_vec()] {
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
        let start = std::time::Instant::now();
        let end = timeout(Duration::from_secs(31), stream.read(&mut [0; 64])).await;
        assert_eq!(end.expect("still open").unwrap(), 0);
        assert!(start.elapsed() > Duration::from_secs(9));
    }
}

/// 数据被篡改时目标看到重置
///
/// 官方：目标看到的是正常结束，会把残缺的上传当成完整的
#[tokio::test]
async fn tampering_resets_the_target() {
    let (server, origin) = (ours("allow-private = true").await, Origin::new().await);
    for command in [1, 5] {
        let mut client = server.connect().await;
        let mut target = origin.open(&mut client, command).await;
        let mut wire = client.encode(b"secret");
        *wire.last_mut().unwrap() ^= 1;
        client.stream.write_all(&wire).await.unwrap();
        assert!(outcome(&mut target).await.is_err());
    }
}

/// 目标异常断开时命令 1也看得出来
///
/// 官方：命令 1 下与正常结束无法区分
#[tokio::test]
async fn one_shot_reveals_target_reset() {
    let (server, origin) = (ours("allow-private = true").await, Origin::new().await);
    let mut client = server.connect().await;
    let mut target = origin.open(&mut client, 1).await;
    target.write_all(b"hello").await.unwrap();
    assert_eq!(client.next().await, reply(b"hello"));
    target.set_zero_linger().unwrap();
    drop(target);
    assert_eq!(client.next().await, Got::CutOff);
}

/// 首选地址连不上时换下一个
///
/// 官方：只试 IPv6，连不上就报错，不换 IPv4
#[tokio::test]
async fn falls_back_to_other_family() {
    let (server, origin) = (
        ours(&format!("allow-private = true\n{}", dns().await)).await,
        Origin::new().await,
    );
    let mut client = server.connect().await;
    client.send(&connect(5, "dual.test", origin.port)).await;
    origin.accept().await;
}

/// 默认不许访问本机和内网
///
/// 官方：不拦
#[tokio::test]
async fn denies_private_targets_by_default() {
    let server = ours(&dns().await).await;
    let public = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    public.connect("1.1.1.1:9").unwrap();
    let public = public.local_addr().unwrap().ip().to_string();
    for host in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "10.0.0.1",
        "64:ff9b::7f00:1",
        "dual.test",
        &public,
    ] {
        let mut client = server.connect().await;
        client.send(&connect(5, host, 22)).await;
        assert_eq!(
            client.next().await,
            failure(0xff, "destination not allowed"),
            "{host}"
        );
    }
    let (mut client, origin, port) = open_udp(&server).await;
    send_datagram(&mut client, &datagram(port, b"x")).await;
    send_datagram(&mut client, &named_datagram("four.test", port, b"x")).await;
    assert!(receive(&origin).await.is_none());
}

/// 配置有误时拒绝启动并说明
///
/// 官方：配置写错时的表现没有对照过
#[tokio::test]
async fn refuses_bad_config_with_reason() {
    let run = |text: &str| {
        let path = std::env::temp_dir().join(format!("snell-test-{:x?}.conf", random::<8>()));
        std::fs::write(&path, text).unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_snell-rs"))
            .arg("-c")
            .arg(&path)
            .output();
        std::fs::remove_file(&path).unwrap();
        let output = output.unwrap();
        assert!(!output.status.success());
        String::from_utf8(output.stderr).unwrap()
    };
    let base = "[snell-server]\nlisten = 127.0.0.1:1\npsk = 0123456789abcdef\n";
    assert!(run(&format!("{base}egress-interface = eth0")).contains("line 4"));
    assert!(run(&format!("{base}mode = unshaped")).contains("mode"));
    let short = run("[snell-server]\nlisten = 127.0.0.1:1\npsk = short-key");
    assert!(short.contains("psk") && !short.contains("short-key"));
}

/// 过大的 UDP 包只丢掉它自己
///
/// 加上来源地址会超过长度字段的上限，硬写进去后面的数据就全部错位
#[tokio::test]
async fn oversized_udp_packet_does_not_break_the_session() {
    let server = ours("allow-private = true").await;
    let (mut client, origin, port) = open_udp(&server).await;
    send_datagram(&mut client, &datagram(port, b"open")).await;
    let (_, from) = receive(&origin).await.expect("the target received nothing");
    let stranger = UdpSocket::bind("[::1]:0").await.unwrap();
    for payload in [&[7; 65527][..], b"small"] {
        stranger
            .send_to(payload, ("::1", from.port()))
            .await
            .unwrap();
    }
    let Got::Data(data) = client.next().await else {
        panic!("not forwarded")
    };
    assert_eq!(data[19..], *b"small");
}
