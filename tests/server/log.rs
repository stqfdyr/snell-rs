//! 日志：真出一次问题，核对写下来的那一行够不够查清楚；以及写日志不会拖累服务。

use super::*;
use tokio::time::sleep;

async fn started(options: &str, setup: Setup) -> Server {
    let program = PathBuf::from(env!("CARGO_BIN_EXE_snell-rs"));
    Server::start_as(program, options, setup).await
}

async fn verbose(options: &str) -> Server {
    let setup = Setup {
        log: Log::Kept,
        verbose: true,
        ..Setup::default()
    };
    started(options, setup).await
}

#[tokio::test]
async fn says_why_a_target_was_not_reached() {
    let server = verbose(&dns().await).await;
    let closed = Origin::new().await.port;
    for (host, reason) in [
        ("missing.test", "no such name"),
        ("four.test", "destination not allowed"),
        ("flaky.test", "DNS failed"),
    ] {
        let mut client = server.connect().await;
        client.send(&connect(5, host, 443)).await;
        client.next().await;
        let line = server.logged(&[host, reason]).await;
        assert!(
            line.contains(&format!("{host}:443 not connected")),
            "{line}"
        );
        let peer = client.stream.local_addr().unwrap();
        assert!(line.starts_with(&format!("[{peer}] ")), "{line}");
    }
    let server = verbose("allow-private = true").await;
    let mut client = server.connect().await;
    client.send(&connect(5, "127.0.0.1", closed)).await;
    client.next().await;
    let target = format!("127.0.0.1:{closed}");
    server.logged(&[&target, "connection refused after"]).await;
}

#[tokio::test]
async fn says_which_side_broke_a_transfer() {
    let (server, origin) = (verbose("allow-private = true").await, Origin::new().await);
    let name = format!("127.0.0.1:{} broken", origin.port);
    for command in [1, 5] {
        for side in ["client", "target"] {
            let mut client = server.connect().await;
            let peer = client.stream.local_addr().unwrap().to_string();
            let mut target = origin.open(&mut client, command).await;
            target.write_all(b"answer").await.unwrap();
            assert_eq!(client.next().await, reply(b"answer"));
            let broken = if side == "client" {
                &client.stream
            } else {
                &target
            };
            broken.set_zero_linger().unwrap();
            if side == "client" {
                drop(client);
            } else {
                drop(target);
            }
            let side = format!("{side} side: Connection reset by peer");
            let parts = [&peer, &name, &side, "5 bytes up, 6 down"];
            server.logged(&parts).await;
        }
    }
    // 目标还没回应就重置
    let mut client = server.connect().await;
    let target = origin.open(&mut client, 5).await;
    target.set_zero_linger().unwrap();
    drop(target);
    server
        .logged(&[&name, "target side", "5 bytes up, 0 down"])
        .await;
}

/// 浏览器会预先建好连接，用不上就关掉，这不算异常
#[tokio::test]
async fn reports_a_target_that_closed_without_answering() {
    let (server, origin) = (verbose("allow-private = true").await, Origin::new().await);
    let mut unused = server.connect().await;
    unused.send(&origin.request(5, b"")).await;
    drop(origin.accept().await);
    unused.next().await;
    let mut client = server.connect().await;
    drop(origin.open(&mut client, 5).await);
    server
        .logged(&["closed without answering", "5 bytes up"])
        .await;
    let peer = unused.stream.local_addr().unwrap().to_string();
    assert!(!server.log().contains(&peer));
}

#[tokio::test]
async fn reports_slow_targets() {
    let options = format!("allow-private = true\n{}", dns().await);
    let (server, origin) = (verbose(&options).await, Origin::new().await);
    let mut client = server.connect().await;
    let request = [&connect(5, "late.test", origin.port)[..], b"early"].concat();
    client.send(&request).await;
    let mut target = origin.accept().await;
    let parts = ["late.test", "slow to connect", "(dns 1.", "using 127.0.0.1"];
    server.logged(&parts).await;
    sleep(Duration::from_millis(3100)).await;
    target.write_all(b"answer").await.unwrap();
    server.logged(&["late.test", "slow to answer: 3."]).await;
}

#[tokio::test]
async fn reports_udp_packets_that_went_nowhere() {
    let server = verbose(&format!("allow-private = true\n{}", dns().await)).await;
    let (mut client, origin, port) = open_udp(&server).await;
    for _ in 0..3 {
        let packet = named_datagram("missing.test", 53, b"x");
        send_datagram(&mut client, &packet).await;
        sleep(Duration::from_millis(100)).await;
    }
    send_datagram(&mut client, &datagram(port, b"x")).await;
    assert!(receive(&origin).await.is_some());
    drop(client);
    server
        .logged(&["udp missing.test:53 dropped: no such name"])
        .await;
    server
        .logged(&["udp session ended", "1 packets up, 0 down, 3 dropped"])
        .await;
    assert_eq!(server.log().matches("missing.test").count(), 1);
}

#[tokio::test]
async fn notices_that_the_server_was_stuck() {
    let server = verbose("").await;
    server.freeze(Duration::from_millis(600)).await;
    server.logged(&["was stuck for"]).await;
}

/// 一切正常时，除了启动那几行什么都不写
#[tokio::test]
async fn is_silent_when_all_is_well() {
    let (server, origin) = (verbose("allow-private = true").await, Origin::new().await);
    let mut client = server.connect().await;
    for _ in 0..2 {
        let mut target = origin.open(&mut client, 5).await;
        client.end().await;
        assert_eq!(outcome(&mut target).await.unwrap(), 0);
        target.write_all(b"answer").await.unwrap();
        drop(target);
        assert_eq!(client.next().await, reply(b"answer"));
        assert_eq!(client.next().await, Got::End);
    }
    let (mut client, origin, port) = open_udp(&server).await;
    send_datagram(&mut client, &datagram(port, b"x")).await;
    let (_, from) = receive(&origin).await.unwrap();
    origin.send_to(b"y", from).await.unwrap();
    client.next().await;
    drop(client);
    sleep(Duration::from_millis(300)).await;
    let log = server.log();
    let version = format!("snell-rs {}\n", env!("CARGO_PKG_VERSION"));
    assert!(log.starts_with(&version), "{log}");
    // 服务端启动时试连的那一次没有出示密钥；测试机器忙时可能真的卡一下
    let expected = |line: &&str| !line.contains("no valid key") && !line.contains("was stuck");
    let rest = log.lines().skip(1).filter(expected);
    assert_eq!(
        Vec::from_iter(rest),
        [format!("listening on {}", server.addr)]
    );
}

/// 不加 -v 时不写任何客户端与目标
#[tokio::test]
async fn names_nobody_unless_asked() {
    let setup = Setup {
        log: Log::Kept,
        ..Setup::default()
    };
    let (server, origin) = (
        started("allow-private = true", setup).await,
        Origin::new().await,
    );
    let mut client = server.connect().await;
    let target = origin.open(&mut client, 5).await;
    target.set_zero_linger().unwrap();
    drop(target);
    client.next().await;
    server.freeze(Duration::from_millis(300)).await;
    sleep(Duration::from_millis(300)).await;
    assert_eq!(server.log().lines().count(), 2, "{}", server.log());
}

/// 没有密钥的人再多，也不会刷屏，更不会挤掉真客户端的行
#[tokio::test]
async fn strangers_cannot_flood_the_log() {
    let (server, origin) = (verbose("allow-private = true").await, Origin::new().await);
    for _ in 0..50 {
        drop(TcpStream::connect(server.addr).await.unwrap());
    }
    drop(origin.open(&mut server.connect().await, 5).await);
    server.logged(&["closed without answering"]).await;
    assert_eq!(server.log().matches("no valid key").count(), 5);
}

/// 描述符用完时每秒会失败十次，只说一次
#[tokio::test]
async fn running_out_of_files_is_reported_once() {
    let setup = Setup {
        log: Log::Kept,
        files: Some(40),
        ..Setup::default()
    };
    let server = started("", setup).await;
    let mut held = Vec::new();
    // 没有密钥的连接占不满描述符，超出的会被挤掉，所以要用通过认证的
    for _ in 0..50 {
        let mut client = server.connect().await;
        client.send(&[1, 6, 0]).await;
        held.push(client);
    }
    sleep(Duration::from_secs(1)).await;
    assert_eq!(server.log().matches("cannot accept").count(), 1);
}

/// 收日志的程序卡住时，丢日志，不停服务
#[tokio::test]
async fn keeps_working_when_nobody_reads_the_log() {
    let setup = Setup {
        log: Log::Full,
        verbose: true,
        ..Setup::default()
    };
    let (server, origin) = (
        started("allow-private = true", setup).await,
        Origin::new().await,
    );
    for _ in 0..3 {
        drop(origin.open(&mut server.connect().await, 5).await);
    }
}

/// 认出重放和错误的密钥时马上写，不等对方断开；扫描的人再多也挤不掉重放
#[tokio::test]
async fn names_replays_and_wrong_keys_at_once() {
    let (server, origin) = (verbose("allow-private = true").await, Origin::new().await);
    let flight = server.connect().await.encode(&origin.request(5, b"early"));
    let mut open = Vec::new();
    for bytes in [&flight[..], &random::<2000>()] {
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        stream.write_all(bytes).await.unwrap();
        open.push(stream);
    }
    server
        .logged(&["no valid key: authentication failed"])
        .await;
    for _ in 0..20 {
        drop(TcpStream::connect(server.addr).await.unwrap());
    }
    let mut replay = TcpStream::connect(server.addr).await.unwrap();
    replay.write_all(&flight).await.unwrap();
    let peer = replay.local_addr().unwrap().to_string();
    server.logged(&[&peer, "replayed"]).await;
}
