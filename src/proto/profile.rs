//! 由 PSK 决定的整形参数，以及据此算出的各段长度。
//!
//! 数值范围是线路格式的一部分，出处见 sing-snell 的 `snellv6/{profile,salt,mixing}.go`。

use super::{
    HEADER_LEN, SALT_LEN, TAG_LEN,
    filler::Filler,
    prf::{Prf, label, reduce},
};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use ring::aead::{AES_128_GCM, LessSafeKey, UnboundKey};

const MAX_EXTRA_PADDING: usize = 0x2da;
/// 达到这个长度的记录不再凑目标长度
const FULL_FRAME: usize = 0x5b4;
const HANDSHAKE: u32 = 0x7053;
const SALT_DOMAIN: u32 = 0x51a7;

struct Padding {
    min: usize,
    max: usize,
    /// 前几条记录一定有填充
    first_records: u32,
    /// 每隔几条记录有一次填充
    interval: u32,
    /// 不超过这个长度的载荷一定有填充
    small_payload: usize,
}

struct Chunks {
    policy: u32,
    initial: usize,
    first_record: usize,
    max: usize,
    step: usize,
    jitter: usize,
    sizes: [usize; 8],
    idle_reset: u64,
}

struct Writes {
    policy: u32,
    /// 前几条记录按 `sequence` 取目标长度，之后从 `sizes` 里选
    first_records: u32,
    sequence: [usize; 8],
    sizes: [usize; 8],
    jitter: usize,
    jitter_percent: usize,
}

struct Mixing {
    mode: u32,
    rounds: u32,
    stride: usize,
    offset: usize,
    block: usize,
}

pub struct Profile {
    psk: Vec<u8>,
    prf: Prf,
    filler: Filler,
    prefix: (usize, usize),
    padding: Padding,
    chunks: Chunks,
    writes: Writes,
    mixing: Mixing,
    salt_block: usize,
    /// 盐的每个字节在盐块里的位置，以及要异或的掩码
    salt_slots: [(u8, u8); SALT_LEN],
}

impl Profile {
    pub fn new(psk: &[u8]) -> Self {
        let prf = Prf::new(psk);
        let pick = |label, lo, hi| prf.pick(label, 0, lo, hi);
        let prefix = |domain, lo, hi| {
            let min = prf.pick(label::PREFIX_MIN, domain, lo, hi);
            let max = (min + prf.pick(label::PREFIX_MAX, domain, 0x10, 0xa0)).min(0x80);
            (min.min(max), max)
        };
        let table = |label, lo, hi| std::array::from_fn(|i| prf.pick(label, i as u32, lo, hi));

        let (min, max) = prefix(HANDSHAKE, 0x10, 0x60);
        let salt_block = SALT_LEN + prf.pick(label::RECORD_PREFIX, HANDSHAKE, min, max);
        let pad_min = pick(label::PAD_MIN, 0x18, 0xa0);
        let initial = pick(label::CHUNK_INITIAL, 0x200, 0x5b4);
        let chunk_max = pick(label::CHUNK_MAX, 0x2000, 0x3fff);

        Self {
            psk: psk.to_vec(),
            filler: Filler::new(&prf),
            prefix: prefix(0, 0x08, 0x50),
            padding: Padding {
                min: pad_min,
                max: (pad_min + pick(label::PAD_MAX, 0xa0, 0x3c0)).min(MAX_EXTRA_PADDING),
                first_records: pick(label::PAD_COUNT, 2, 8) as u32,
                interval: pick(label::PAD_INTERVAL, 2, 11) as u32,
                small_payload: pick(label::SMALL_LIMIT, 0x60, 0x300),
            },
            chunks: Chunks {
                policy: prf.fixed(label::CHUNK_POLICY, 0) % 3,
                initial,
                first_record: prf
                    .pick(label::CHUNK_INITIAL, 0xf17c, 0x100, 0x300)
                    .min(initial),
                max: chunk_max,
                step: pick(label::CHUNK_STEP, 0x400, 0x1000).min(0xb68),
                jitter: pick(label::CHUNK_JITTER, 0x10, 0xc0).min(0xb6),
                sizes: table(label::CHUNK_BUCKET, 0x1000, chunk_max),
                idle_reset: pick(label::IDLE_RESET, 0x0c, 0x5a) as u64,
            },
            writes: Writes {
                policy: prf.fixed(label::WRITE_POLICY, 0) % 3,
                first_records: pick(label::WRITE_FIRST, 4, 8) as u32,
                sequence: table(label::WRITE_SEQ, 0x168, 0x5b4),
                sizes: table(label::WRITE_BUCKET, 0x140, 0x5b4),
                jitter: pick(label::WRITE_JITTER, 0x08, 0x60),
                jitter_percent: prf.pick(label::WRITE_POLICY, 0x504c, 8, 0x30),
            },
            mixing: Mixing {
                mode: prf.fixed(label::MIX_MODE, 0) % 3,
                rounds: pick(label::MIX_ROUNDS, 1, 3) as u32,
                stride: pick(label::MIX_STRIDE, 2, 13),
                offset: pick(label::MIX_OFFSET_BASE, 0, 15),
                block: pick(label::MIX_BLOCK, 8, 0x40),
            },
            salt_block,
            salt_slots: salt_slots(&prf, salt_block),
            prf,
        }
    }

    /// 盐块的长度
    pub fn salt_block(&self) -> usize {
        self.salt_block
    }

    /// 把盐打散写进盐块，其余位置是填充
    pub(super) fn write_salt(&self, salt: &[u8; SALT_LEN], block: &mut [u8]) {
        self.fill(u32::MAX, block);
        for (byte, &(at, mask)) in salt.iter().zip(&self.salt_slots) {
            block[usize::from(at)] = byte ^ mask;
        }
    }

    pub(super) fn read_salt(&self, block: &[u8]) -> [u8; SALT_LEN] {
        self.salt_slots
            .map(|(at, mask)| block[usize::from(at)] ^ mask)
    }

    pub(super) fn key(&self, salt: &[u8; SALT_LEN]) -> LessSafeKey {
        let params = Params::new(8, 3, 1, Some(32)).expect("valid parameters");
        let mut key = [0; 32];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(&self.psk, salt, &mut key, &mut [Block::default(); 8])
            .expect("the PSK length was checked with the configuration");
        LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key[..16]).expect("valid key length"))
    }

    pub(super) fn fill(&self, seq: u32, out: &mut [u8]) {
        self.filler.fill(&self.prf, seq, out);
    }

    pub(super) fn prefix_len(&self, seq: u32) -> usize {
        reduce(
            self.prf.value(label::RECORD_PREFIX, seq, 0),
            self.prefix.0,
            self.prefix.1,
        )
    }

    /// 第 `seq` 条记录最多装多少载荷；`size` 是当前的基准大小
    pub(super) fn payload_limit(&self, seq: u32, size: usize) -> usize {
        let c = &self.chunks;
        let limit = match c.policy {
            1 => c.sizes[self.prf.value(label::CHUNK_SIZE, seq, size as u32) as usize % 8],
            2 => {
                let raw = self.prf.value(label::CHUNK_JITTER_VALUE, seq, size as u32);
                size + raw as usize % (c.jitter * 2 + 1) - c.jitter
            }
            _ => size,
        };
        let limit = limit.min(c.max);
        if seq == 0 {
            limit.min(c.first_record)
        } else {
            limit
        }
    }

    pub(super) fn initial_size(&self) -> usize {
        self.chunks.initial
    }

    pub(super) fn next_size(&self, size: usize) -> usize {
        (size + self.chunks.step).min(self.chunks.max)
    }

    /// 停顿超过这么多秒，基准大小回到初始值
    pub(super) fn idle_reset(&self) -> u64 {
        self.chunks.idle_reset
    }

    /// `salt_block` 在带盐块的首条记录里是盐块长度，否则为 0
    pub(super) fn padding_len(
        &self,
        seq: u32,
        payload: usize,
        prefix: usize,
        salt_block: usize,
    ) -> usize {
        let p = &self.padding;
        let mut padding = 0;
        if seq < p.first_records
            || (payload > 0 && payload <= p.small_payload)
            || seq.is_multiple_of(p.interval)
        {
            padding = reduce(
                self.prf.value(label::PAYLOAD_PAD, seq, payload as u32),
                p.min,
                p.max,
            );
        }
        let tag = if payload > 0 { TAG_LEN } else { 0 };
        let frame = salt_block + prefix + HEADER_LEN + padding + payload + tag;
        padding += (self.target_len(seq, frame).saturating_sub(frame)).min(MAX_EXTRA_PADDING);
        if salt_block > 0 {
            // 首条记录里非密文字节要占到一定比例
            let clear = salt_block - SALT_LEN + prefix;
            let cipher = SALT_LEN + HEADER_LEN + payload + tag;
            let wanted = (cipher * 25).div_ceil(75).max(0xc0);
            if clear + padding < wanted {
                padding = (wanted - clear).min(p.max + MAX_EXTRA_PADDING);
            }
        }
        padding
    }

    /// 长 `frame` 的记录要凑到的长度，不小于 `frame`
    fn target_len(&self, seq: u32, frame: usize) -> usize {
        if frame >= FULL_FRAME {
            return frame;
        }
        let w = &self.writes;
        let mut target = if seq < w.first_records {
            w.sequence[seq as usize]
        } else {
            w.sizes[self.prf.value(label::WRITE_TARGET, seq, frame as u32) as usize % 8]
        };
        if w.policy == 2 {
            let raw = self.prf.value(label::WRITE_JITTER_VALUE, seq, 0) as usize;
            target = target + raw % (w.jitter * 2 + 1) - w.jitter;
        }
        let spread = (frame * w.jitter_percent / 100).min(MAX_EXTRA_PADDING);
        if self.prf.value(label::WRITE_TARGET, seq, spread as u32) & 1 == 0 {
            target += spread;
        } else if target > spread / 2 {
            target -= spread / 2;
        }
        while frame > target {
            let next = w.sizes[self.prf.value(label::WRITE_NEXT, seq, target as u32) as usize % 8];
            target = if next > target {
                next
            } else {
                target + self.padding.max
            };
        }
        target
    }

    /// 按固定花样互换填充与密文的部分字节；再做一次即还原
    pub(super) fn mix(&self, seq: u32, padding: &mut [u8], cipher: &mut [u8]) {
        let m = &self.mixing;
        let len = padding.len().min(cipher.len());
        // 每轮的步长或起点不同，轮数由 PSK 决定
        for round in 0..m.rounds {
            let stride = m.stride + (round % 3) as usize;
            let start = match m.mode {
                0 => m.offset % stride,
                1 => {
                    let first = (round & 1) as usize * m.block;
                    for at in (first..len)
                        .step_by(m.block * 2)
                        .take_while(|at| at + m.block <= len)
                    {
                        padding[at..at + m.block].swap_with_slice(&mut cipher[at..at + m.block]);
                    }
                    continue;
                }
                _ => {
                    let raw = u64::from(self.prf.value(label::MIX_OFFSET, seq, round));
                    ((raw + m.offset as u64) % stride as u64) as usize
                }
            };
            for at in (start..len).step_by(stride) {
                std::mem::swap(&mut padding[at], &mut cipher[at]);
            }
        }
    }
}

fn salt_slots(prf: &Prf, len: usize) -> [(u8, u8); SALT_LEN] {
    let rounds = prf.pick(label::MIX_ROUNDS, SALT_DOMAIN, 1, 4) as u32;
    let stride = prf.pick(label::MIX_STRIDE, SALT_DOMAIN, 0x11, 0xfb);
    let mut order: Vec<u8> = (0..len as u8).collect();
    for round in 0..rounds {
        for i in 0..len {
            let raw = prf.salt_shuffle(SALT_DOMAIN + round, i) as usize;
            order.swap(i, i + raw % (len - i));
        }
    }
    std::array::from_fn(|i| (order[i], (i * stride) as u8 ^ prf.salt_mask(SALT_DOMAIN, i)))
}
