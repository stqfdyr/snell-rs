//! 由 PSK 决定的伪随机函数，所有整形参数都从这里取。
//!
//! 常数是线路格式的一部分，出处见 sing-snell 的 `snellv6/profile.go`。

use blake2::{Blake2b, Digest, digest::consts::U32};

const GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
const DOMAIN_MUL: u64 = 0xd6e8_feb8_6659_fd93;
/// 与 PSK 一起做哈希的固定前缀
const SECRET_PREFIX: [u8; 24] = [
    0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94, 0x33, 0x18, 0xc0, 0x6e,
    0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
];

/// 取的是哪个参数
pub mod label {
    pub const PADDING: u32 = 0;
    pub const BIT_PERCENT: u32 = 1;
    pub const MOTIF: u32 = 2;
    pub const MIX_OFFSET: u32 = 3;
    pub const GENERATOR: u32 = 6;
    pub const PAD_MIN: u32 = 7;
    pub const PAD_MAX: u32 = 8;
    pub const PAD_COUNT: u32 = 9;
    pub const PAD_INTERVAL: u32 = 10;
    pub const SMALL_LIMIT: u32 = 11;
    pub const BIT_MIN: u32 = 12;
    pub const BIT_MAX: u32 = 13;
    pub const PREFIX_MIN: u32 = 14;
    pub const PREFIX_MAX: u32 = 15;
    pub const MIX_MODE: u32 = 16;
    pub const MIX_ROUNDS: u32 = 17;
    pub const MIX_STRIDE: u32 = 18;
    pub const MIX_OFFSET_BASE: u32 = 19;
    pub const MIX_BLOCK: u32 = 20;
    pub const CHUNK_POLICY: u32 = 21;
    pub const CHUNK_INITIAL: u32 = 22;
    pub const CHUNK_MAX: u32 = 23;
    pub const CHUNK_STEP: u32 = 24;
    pub const CHUNK_JITTER: u32 = 25;
    pub const CHUNK_BUCKET: u32 = 26;
    pub const IDLE_RESET: u32 = 27;
    pub const WRITE_POLICY: u32 = 28;
    pub const WRITE_FIRST: u32 = 29;
    pub const WRITE_BUCKET: u32 = 30;
    pub const WRITE_SEQ: u32 = 31;
    pub const WRITE_JITTER: u32 = 32;
    pub const RECORD_PREFIX: u32 = 33;
    pub const PAYLOAD_PAD: u32 = 34;
    pub const WRITE_TARGET: u32 = 35;
    pub const WRITE_JITTER_VALUE: u32 = 36;
    pub const WRITE_NEXT: u32 = 37;
    pub const CHUNK_SIZE: u32 = 38;
    pub const CHUNK_JITTER_VALUE: u32 = 39;
}

/// 每类参数各用一把由 PSK 派生的子密钥
pub struct Prf {
    profile: u64,
    prefix: u64,
    motif: u64,
    salt: u64,
    mix: u64,
    chunk: u64,
    write: u64,
}

impl Prf {
    pub fn new(psk: &[u8]) -> Self {
        let secret = Blake2b::<U32>::new()
            .chain_update(SECRET_PREFIX)
            .chain_update(psk)
            .finalize();
        let (words, _) = secret.as_chunks::<8>();
        let [a, b, c, d] = std::array::from_fn(|i| u64::from_le_bytes(words[i]));
        let derive = |label: u64, seed: u64| {
            splitmix(
                label.wrapping_mul(DOMAIN_MUL)
                    ^ seed.wrapping_add(0xa076_1d64_78bd_642f)
                    ^ a
                    ^ b.wrapping_add(GAMMA)
                    ^ c.rotate_left(17)
                    ^ d.rotate_right(11),
            )
        };
        Self {
            profile: derive(5, 0xb46c_2e7d_9a15_38f1),
            prefix: derive(0, 0x5d92_17c0_83e6_4ab9),
            motif: derive(2, 0xa71f_0c54_d839_6e2b),
            salt: derive(3, 0x3e8a_91b5_2740_f6cd),
            mix: derive(16, 0xc9f4_260b_7d1e_835a),
            chunk: derive(21, 0x62d0_b5e1_9c4a_783f),
            write: derive(28, 0x917b_3c48_e6a2_05d4),
        }
    }

    fn key(&self, label: u32) -> u64 {
        match label {
            0 | 1 | 14 | 15 | 33 | 34 => self.prefix,
            2 => self.motif,
            3 | 16..=20 => self.mix,
            21..=26 | 38 | 39 => self.chunk,
            28..=32 | 35..=37 => self.write,
            _ => self.profile,
        }
    }

    /// 随记录变化的值
    pub fn value(&self, label: u32, a: u32, b: u32) -> u32 {
        hash(self.key(label), label, a.into(), b.into())
    }

    /// 只由 PSK 决定的值
    pub fn fixed(&self, label: u32, domain: u32) -> u32 {
        self.value(label, 0, domain)
    }

    /// 只由 PSK 决定、落在 `lo..=hi` 的值
    pub fn pick(&self, label: u32, domain: u32, lo: usize, hi: usize) -> usize {
        reduce(self.fixed(label, domain), lo, hi)
    }

    /// 填满 `out`。内容还取决于长度，不能分段填
    pub fn bytes(&self, label: u32, a: u32, out: &mut [u8]) {
        let mut seed = self.key(label)
            ^ u64::from(a)
                .wrapping_mul(DOMAIN_MUL)
                .wrapping_add(0xb57d_e1f3_f82c_b33f)
            ^ u64::from(label).wrapping_mul(0xa24b_aed4_963e_e407)
            ^ (out.len() as u64)
                .wrapping_mul(0x1656_67b1_9e37_79f9)
                .wrapping_add(0x0d4c_d3e7_b14a_36d7);
        let (words, tail) = out.as_chunks_mut::<8>();
        for word in words {
            seed = seed.wrapping_add(GAMMA);
            *word = splitmix(seed).to_le_bytes();
        }
        let last = splitmix(seed.wrapping_add(GAMMA)).to_le_bytes();
        tail.copy_from_slice(&last[..tail.len()]);
    }

    /// 盐块置换：某一轮里第 `index` 步的取值
    pub fn salt_shuffle(&self, domain: u32, index: usize) -> u32 {
        fold(splitmix(
            spread_b(index as u64)
                ^ self.salt
                ^ 0xdaa6_6d2c_7ddf_743f
                ^ spread_a(u64::from(domain)),
        ))
    }

    pub fn salt_mask(&self, domain: u32, index: usize) -> u8 {
        hash(self.salt, label::MOTIF, domain.into(), index as u64) as u8
    }
}

pub fn reduce(raw: u32, lo: usize, hi: usize) -> usize {
    lo + raw as usize % (hi - lo + 1)
}

fn hash(key: u64, label: u32, a: u64, b: u64) -> u32 {
    fold(splitmix(
        key ^ spread_b(b) ^ u64::from(label).wrapping_mul(GAMMA) ^ spread_a(a),
    ))
}

fn splitmix(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn fold(x: u64) -> u32 {
    (x ^ (x >> 32)) as u32
}

fn spread_a(a: u64) -> u64 {
    a.wrapping_mul(0xe703_7ed1_a0b4_28db)
        .wrapping_add(0x8f39_07f7_b2b8_0c35)
}

fn spread_b(b: u64) -> u64 {
    b.wrapping_mul(0x5899_65cc_7537_4cc3)
        .wrapping_add(0x33a2_13ec_50ff_e2e9)
}
