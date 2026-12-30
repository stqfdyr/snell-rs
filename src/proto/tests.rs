use super::*;
use crate::buffer::{Buffer, READ_SIZE};
use blake2::{Blake2b, Digest, digest::consts::U8};
use std::{io::IoSliceMut, sync::Arc};

const LENGTHS: [usize; 11] = [1, 90_000, 262_144, 7, 0, 4096, 200_001, 300, 262_144, 0, 65];

fn profile(number: u32) -> Arc<Profile> {
    Arc::new(Profile::new(format!("test-psk-{number:08}").as_bytes()))
}

fn plain(len: usize, seed: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 251 + seed) as u8).collect()
}

/// 长度 0 表示结束记录；每三次写入之间停顿一次，让记录大小回到初始值
fn encode(
    profile: &Arc<Profile>,
    mut write: impl FnMut(&mut Encoder, &[u8], u64) -> Vec<u8>,
) -> Vec<u8> {
    let mut encoder = Encoder::new(profile.clone(), std::array::from_fn(|i| i as u8));
    let (mut wire, mut now) = (Vec::new(), 5);
    for (i, len) in LENGTHS.into_iter().enumerate() {
        now += if i % 3 == 0 { 100 } else { 3 };
        if len == 0 {
            let mut out = Buffer::take();
            encoder.end(now, &mut out);
            wire.extend_from_slice(&out);
        } else {
            wire.extend(write(&mut encoder, &plain(len, i), now));
        }
    }
    wire
}

fn copying(encoder: &mut Encoder, data: &[u8], now: u64) -> Vec<u8> {
    let mut out = Buffer::take();
    encoder.data(&[], data, now, &mut out);
    out.to_vec()
}

fn in_place(encoder: &mut Encoder, mut data: &[u8], now: u64) -> Vec<u8> {
    let mut wire = Vec::new();
    while !data.is_empty() {
        let mut out = Buffer::take();
        let plan = encoder.plan(READ_SIZE, now);
        let mut slots = std::array::from_fn(|_| IoSliceMut::new(&mut []));
        let count = plan.slots(&mut out, &mut slots);
        let mut len = 0;
        for slot in &mut slots[..count] {
            let step = slot.len().min(data.len());
            slot[..step].copy_from_slice(&data[..step]);
            data = &data[step..];
            len += step;
        }
        encoder.commit(&plan, len, now, &mut out);
        wire.extend_from_slice(&out);
    }
    wire
}

/// 线路格式没有变
///
/// 期望值来自与官方 6.0.0、sing-box 1.14.11 互通过的实现。
/// 64 个 PSK 覆盖全部填充样式、混合方式和分块策略
#[test]
fn wire_format_is_unchanged() {
    let mut hash = Blake2b::<U8>::new();
    for number in 0..64 {
        hash.update(encode(&profile(number), copying));
    }
    assert_eq!(hash.finalize()[..], 0x8eaa_7502_878b_fc41_u64.to_be_bytes());
}

/// 直接收到最终位置与先收再拷贝结果相同
#[test]
fn in_place_matches_copying() {
    for number in 0..200 {
        let profile = profile(number);
        assert!(
            encode(&profile, copying) == encode(&profile, in_place),
            "psk {number}"
        );
    }
}

/// 分段到达也能还原
#[test]
fn decodes_split_input() {
    for number in 0..40 {
        let profile = profile(number);
        let wire = encode(&profile, copying);
        for step in [usize::MAX, 7777, 1400] {
            let mut decoder = Decoder::new(profile.clone());
            let (mut pending, mut data, mut ends) = (Vec::new(), Vec::new(), 0);
            for part in wire.chunks(step.min(wire.len())) {
                pending.extend_from_slice(part);
                loop {
                    let (used, event) = decoder.decode(&mut pending).unwrap();
                    let more = event.is_some();
                    match event {
                        Some(Event::Data(range)) => data.extend_from_slice(&pending[range]),
                        Some(Event::End) => ends += 1,
                        None => {}
                    }
                    pending.drain(..used);
                    if !more {
                        break;
                    }
                }
            }
            let want: Vec<u8> = LENGTHS
                .into_iter()
                .enumerate()
                .flat_map(|(i, len)| plain(len, i))
                .collect();
            assert!(
                pending.is_empty() && data == want && ends == 2,
                "psk {number}, step {step}"
            );
        }
    }
}

/// 任何一处改动都会被发现
#[test]
fn detects_any_modification() {
    let profile = profile(1);
    let mut encoder = Encoder::new(profile.clone(), [9; SALT_LEN]);
    let wire = copying(&mut encoder, b"hello", 0);
    let mut unnoticed = 0;
    for at in 0..wire.len() {
        let mut bad = wire.clone();
        bad[at] ^= 0x10;
        let mut decoder = Decoder::new(profile.clone());
        // 头解开之前不算认证；改动填充要到载荷才查得出
        if decoder.decode(&mut bad).is_ok() {
            unnoticed += 1;
        }
    }
    // 盐块里除盐以外的填充不受保护，协议如此
    assert_eq!(unnoticed, profile.salt_block() - SALT_LEN);
}

/// 认证之后才有盐
#[test]
fn salt_is_known_only_after_authentication() {
    let profile = profile(2);
    let salt = [7; SALT_LEN];
    let mut wire = copying(&mut Encoder::new(profile.clone(), salt), b"x", 0);
    let mut decoder = Decoder::new(profile.clone());
    let (used, _) = decoder.decode(&mut wire[..profile.salt_block()]).unwrap();
    assert_eq!(decoder.salt(), None);
    decoder.decode(&mut wire[used..]).unwrap();
    assert_eq!(decoder.salt(), Some(&salt));
}

/// 解析请求
#[test]
fn parses_requests() {
    let target = |host| Target { host, port: 443 };
    let name = |text: &str| Host::Name(text.into());
    let connect =
        |text: &[u8]| [&[1, 5, 2, 9, 9, text.len() as u8], text, &[1, 187, b'd']].concat();
    for (text, host) in [
        ("example.com", name("example.com")),
        ("1.2.3.4", Host::Ip([1, 2, 3, 4].into())),
        ("::ffff:1.2.3.4", Host::Ip([1, 2, 3, 4].into())),
    ] {
        let want = Request::Connect {
            reuse: true,
            target: target(host),
            data: b"d",
        };
        assert_eq!(Request::parse(&connect(text.as_bytes())), Some(want));
    }
    assert_eq!(Request::parse(&connect(&[0xff])), None);
    let full = connect(b"example.com");
    for len in 0..full.len() - 1 {
        assert_eq!(Request::parse(&full[..len]), None, "truncated to {len}");
    }
    assert_eq!(Datagram::parse(&[1, 0, 5, 1, 2, 3, 4, 0, 80]), None);
    assert_eq!(Datagram::parse(&[1, 0, 6, 1]), None);
    assert_eq!(Datagram::parse(&[]), None);
}

/// 随便什么输入都不会让解析崩溃
#[test]
fn arbitrary_input_never_panics() {
    let mut state = 1u64;
    let mut random = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let profile = Arc::new(Profile::new(b"0123456789abcdef"));
    for round in 0..200_000 {
        let len = random() as usize % 64;
        let mut input: Vec<u8> = (0..len).map(|_| random() as u8).collect();
        // 开头多半合法，才走得到后面的分支
        for (byte, valid) in input.iter_mut().zip([1, [0, 1, 5, 6][round % 4], 0, 4]) {
            if !random().is_multiple_of(4) {
                *byte = valid;
            }
        }
        let _ = Request::parse(&input);
        let _ = Datagram::parse(&input);
    }
    for _ in 0..200 {
        let len = random() as usize % 2000;
        let mut input: Vec<u8> = (0..len).map(|_| random() as u8).collect();
        let event = Decoder::new(profile.clone()).decode(&mut input);
        assert!(!matches!(event, Ok((_, Some(_)))));
    }
}
