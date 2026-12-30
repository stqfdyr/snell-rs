//! 填充内容的四种样式，由 PSK 选定一种。
//!
//! 按定长块写成无分支运算，编译器才能向量化；尾部补成整块走同一段代码。

use super::prf::{Prf, label, reduce};

const BLOCK: usize = 32;

/// 第 n 行的字节大致有 n 个比特为 1
#[rustfmt::skip]
static DENSITY: [[u8; 16]; 8] = [
    [0; 16],
    [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80],
    [0x03,0x05,0x09,0x11,0x21,0x41,0x81,0x06,0x0a,0x12,0x22,0x42,0x82,0x0c,0x18,0x24],
    [0x07,0x0b,0x13,0x23,0x43,0x83,0x0d,0x19,0x31,0x61,0xc1,0x0e,0x1c,0x38,0x70,0xe0],
    [0x0f,0x17,0x27,0x47,0x87,0x1b,0x33,0x63,0xc3,0x1d,0x39,0x71,0xe1,0x3c,0x78,0xf0],
    [0xf8,0xf4,0xec,0xdc,0xbc,0x7c,0xf2,0xe6,0xce,0x9e,0x3e,0xf1,0xe3,0xc7,0x8f,0x1f],
    [0xfc,0xfa,0xf6,0xee,0xde,0xbe,0x7e,0xf9,0xf5,0xed,0xdd,0xbd,0x7d,0xf3,0xe7,0xdb],
    [0xfe,0xfd,0xfb,0xf7,0xef,0xdf,0xbf,0x7f,0xfe,0xfd,0xfb,0xf7,0xef,0xdf,0xbf,0x7f],
];

pub enum Filler {
    /// 按比特密度（百分比范围）取字节
    Density { min: usize, max: usize },
    /// 可打印字符、0x80–0xbf、0xc0–0xff 三类混合；字段是累计权重
    Classes {
        printable: u16,
        middle: u16,
        total: u16,
    },
    /// 低四位限制在 0–9
    Digits { offset: u8 },
    /// 重复的图样，间或插入数字字符
    Motif { unit: usize, period: usize },
}

impl Filler {
    pub fn new(prf: &Prf) -> Self {
        let pick = |domain, lo, hi| prf.pick(label::GENERATOR, domain, lo, hi);
        match prf.fixed(label::GENERATOR, 0) & 3 {
            0 => Self::Density {
                min: prf.pick(label::BIT_MIN, 0, 0x18, 0x29),
                max: prf.pick(label::BIT_MAX, 0, 0x3a, 0x4c),
            },
            1 => {
                let printable = pick(1, 0x18, 0x80) as u16;
                let middle = printable + pick(2, 0x10, 0x60) as u16;
                Self::Classes {
                    printable,
                    middle,
                    total: middle + pick(3, 0x10, 0x60) as u16,
                }
            }
            2 => Self::Digits {
                offset: pick(4, 0, 9) as u8,
            },
            _ => Self::Motif {
                unit: pick(5, 1, 8),
                period: pick(6, 7, 0x17),
            },
        }
    }

    /// 把第 `seq` 条记录的填充写满 `out`
    pub fn fill(&self, prf: &Prf, seq: u32, out: &mut [u8]) {
        if out.is_empty() {
            return;
        }
        prf.bytes(label::PADDING, seq, out);
        match *self {
            Self::Density { min, max } => {
                let percent = reduce(prf.value(label::BIT_PERCENT, seq, 0), min, max);
                density(out, &DENSITY[((percent * 8 + 50) / 100).clamp(1, 7)]);
            }
            Self::Classes {
                printable,
                middle,
                total,
            } => classes(out, printable, middle, total),
            Self::Digits { offset } => digits(out, offset),
            Self::Motif { unit, period } => {
                let mut pattern = [0; 32];
                prf.bytes(label::MOTIF, seq, &mut pattern);
                motif(out, &pattern, unit, period);
            }
        }
    }
}

/// 对每块调用 `f(块首偏移的低 8 位, 块)`
fn blocks(out: &mut [u8], f: impl Fn(u8, &mut [u8; BLOCK])) {
    let (full, tail) = out.as_chunks_mut::<BLOCK>();
    let mut at = 0u8;
    for block in full {
        f(at, block);
        at = at.wrapping_add(BLOCK as u8);
    }
    if !tail.is_empty() {
        let mut block = [0; BLOCK];
        block[..tail.len()].copy_from_slice(tail);
        f(at, &mut block);
        tail.copy_from_slice(&block[..tail.len()]);
    }
}

fn density(out: &mut [u8], row: &[u8; 16]) {
    blocks(out, |at, block| {
        for (i, byte) in block.iter_mut().enumerate() {
            let value = *byte;
            let raw = value.wrapping_add(at.wrapping_add(i as u8));
            let turn = (raw ^ (value >> 4)) & 7;
            *byte = row[usize::from((raw ^ value) & 15)].rotate_left(turn.into());
        }
    });
}

fn classes(out: &mut [u8], printable: u16, middle: u16, total: u16) {
    blocks(out, |at, block| {
        for (i, byte) in block.iter_mut().enumerate() {
            let (value, i) = (*byte, at.wrapping_add(i as u8));
            // 即 value % total：total 不小于 56，减四次足够
            let mut bucket = u16::from(value);
            for _ in 0..4 {
                bucket -= if bucket >= total { total } else { 0 };
            }
            // 即 (value + i) % 95
            let mut low = value.wrapping_add(i);
            for _ in 0..2 {
                low -= if low >= 95 { 95 } else { 0 };
            }
            let low = 0x20 + low;
            let mid = 0x80 | ((value ^ i) & 0x3f);
            let high = 0xc0 | (value.wrapping_add(i.wrapping_mul(7)) & 0x3f);
            *byte = if bucket < printable {
                low
            } else if bucket < middle {
                mid
            } else {
                high
            };
        }
    });
}

fn digits(out: &mut [u8], offset: u8) {
    blocks(out, |_, block| {
        for (i, byte) in block.iter_mut().enumerate() {
            let (value, i) = (*byte, i as u8);
            let mut low = (value & 15) + offset + (i & 1);
            for _ in 0..2 {
                low -= if low >= 10 { 10 } else { 0 };
            }
            *byte = (value.wrapping_add(((i & 3) << 4) + 0x30) & 0xf0) | low;
        }
    });
}

fn motif(out: &mut [u8], pattern: &[u8; 32], unit: usize, period: usize) {
    // 展开到从任何起点都够读一个周期
    let len = unit * 4;
    let pattern: [u8; 64] = std::array::from_fn(|i| pattern[i % len]);
    let step = (unit + 3) as u8;
    let (mut at, mut offset) = (0u8, 0);
    for chunk in out.chunks_mut(period) {
        let body = chunk.len().min(period - 3);
        for (i, (byte, mask)) in chunk[..body].iter_mut().zip(&pattern[offset..]).enumerate() {
            *byte = step.wrapping_mul(at.wrapping_add(i as u8)) ^ mask;
        }
        for byte in chunk.iter_mut().take(period - 1).skip(period - 3) {
            *byte = 0x30 | (*byte % 10);
        }
        at = at.wrapping_add(period as u8);
        offset = (offset + period) % len;
    }
}
