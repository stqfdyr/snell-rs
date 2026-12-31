//! 记录的编码与解码。

use super::{HEADER_LEN, Profile, SALT_LEN, TAG_LEN};
use crate::buffer::Buffer;
use ring::aead::{Aad, LessSafeKey, Nonce};
use std::{fmt, io::IoSliceMut, ops::Range, sync::Arc};

const VERSION: u8 = 4;

/// 加解密用的密钥，随机数每用一次加一
struct Cipher {
    key: LessSafeKey,
    counter: u64,
}

impl Cipher {
    fn new(profile: &Profile, salt: &[u8; SALT_LEN]) -> Self {
        Self {
            key: profile.key(salt),
            counter: 0,
        }
    }

    fn nonce(&mut self) -> Nonce {
        let mut nonce = [0; 12];
        nonce[..8].copy_from_slice(&self.counter.to_le_bytes());
        self.counter += 1;
        Nonce::assume_unique_for_key(nonce)
    }

    /// 加密 `data` 除末尾标签外的部分，并写入标签
    fn seal(&mut self, aad: &[u8], data: &mut [u8]) {
        let nonce = self.nonce();
        let (data, tag) = data.split_at_mut(data.len() - TAG_LEN);
        let sealed = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(aad), data);
        tag.copy_from_slice(
            sealed
                .expect("a record is far below the size limit")
                .as_ref(),
        );
    }

    fn open(&mut self, aad: &[u8], data: &mut [u8]) -> Result<(), Error> {
        let nonce = self.nonce();
        self.key
            .open_in_place(nonce, Aad::from(aad), data)
            .map(|_| ())
            .map_err(|_| Error::Forged)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// 密钥不对，或内容被改过
    Forged,
    /// 解密成功但版本不认识
    Version(u8),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forged => f.write_str("decryption failed"),
            Self::Version(v) => write!(f, "unknown record version {v}"),
        }
    }
}

impl std::error::Error for Error {}

/// 一条记录里各段的长度
#[derive(Clone, Copy, Default)]
struct Layout {
    salt_block: usize,
    prefix: usize,
    padding: usize,
    payload: usize,
}

impl Layout {
    /// 载荷的起点
    fn body(&self) -> usize {
        self.salt_block + self.prefix + HEADER_LEN + self.padding
    }

    fn len(&self) -> usize {
        self.body()
            + if self.payload > 0 {
                self.payload + TAG_LEN
            } else {
                0
            }
    }
}

/// 决定下一条记录装多少的状态。可复制，这样能预先排版而不影响真正的状态
#[derive(Clone, Copy)]
struct Pace {
    seq: u32,
    size: usize,
    last: Option<u64>,
}

impl Pace {
    fn next_limit(&mut self, profile: &Profile, now: u64) -> usize {
        if self
            .last
            .is_none_or(|last| now - last > profile.idle_reset())
        {
            self.size = profile.initial_size();
        }
        let limit = profile.payload_limit(self.seq, self.size);
        self.size = profile.next_size(self.size);
        self.last = Some(now);
        limit
    }
}

/// 预先排好的若干条装满的记录，明文可以直接收到最终位置
pub struct Plan {
    /// 每条记录的起点与布局
    records: [(usize, Layout); Self::MAX],
    count: usize,
}

impl Plan {
    pub const MAX: usize = 32;

    fn end(&self) -> usize {
        self.records[..self.count]
            .last()
            .map_or(0, |(start, layout)| start + layout.len())
    }

    /// 各条记录放明文的位置，返回个数。`out` 必须是空的，之后原样交给 `Encoder::commit`
    pub fn slots<'a>(&self, out: &'a mut Buffer, slots: &mut [IoSliceMut<'a>; Self::MAX]) -> usize {
        let mut rest = out.spare(self.end());
        let mut at = 0;
        for (slot, (start, layout)) in slots.iter_mut().zip(&self.records[..self.count]) {
            let body = start + layout.body();
            let (space, tail) = rest.split_at_mut(body - at).1.split_at_mut(layout.payload);
            *slot = IoSliceMut::new(space);
            rest = tail;
            at = body + layout.payload;
        }
        self.count
    }
}

/// 一个方向的编码器。`now` 是单调递增的秒数
pub struct Encoder {
    profile: Arc<Profile>,
    cipher: Cipher,
    pace: Pace,
    /// 还没发出的盐
    salt: Option<[u8; SALT_LEN]>,
}

impl Encoder {
    /// `salt` 必须是新取的随机数
    pub fn new(profile: Arc<Profile>, salt: [u8; SALT_LEN]) -> Self {
        let cipher = Cipher::new(&profile, &salt);
        let pace = Pace {
            seq: 0,
            size: 0,
            last: None,
        };
        Self {
            profile,
            cipher,
            pace,
            salt: Some(salt),
        }
    }

    /// 把 `head` 与 `data` 连起来编成若干条记录
    pub fn data(&mut self, mut head: &[u8], mut data: &[u8], now: u64, out: &mut Buffer) {
        while !head.is_empty() || !data.is_empty() {
            let limit = self.pace.next_limit(&self.profile, now);
            let (a, b);
            (a, head) = head.split_at(head.len().min(limit));
            (b, data) = data.split_at(data.len().min(limit - a.len()));
            self.record(a, b, out);
        }
    }

    /// 把 `head` 与 `data` 编成一条记录，不受大小限制：一个 UDP 包必须占恰好一条
    pub fn datagram(&mut self, head: &[u8], data: &[u8], now: u64, out: &mut Buffer) {
        self.pace.next_limit(&self.profile, now);
        self.record(head, data, out);
    }

    /// 结束这个方向
    pub fn end(&mut self, now: u64, out: &mut Buffer) {
        self.pace.next_limit(&self.profile, now);
        self.record(&[], &[], out);
    }

    /// 排出够装 `want` 字节的记录，假设每条都装满
    pub fn plan(&self, want: usize, now: u64) -> Plan {
        let mut pace = self.pace;
        let mut plan = Plan {
            records: [Default::default(); Plan::MAX],
            count: 0,
        };
        let (mut start, mut total) = (0, 0);
        while total < want && plan.count < Plan::MAX {
            let limit = pace.next_limit(&self.profile, now);
            let layout = self.layout(pace.seq, self.salt.is_some() && plan.count == 0, limit);
            plan.records[plan.count] = (start, layout);
            plan.count += 1;
            start += layout.len();
            total += limit;
            pace.seq = pace.seq.wrapping_add(1);
        }
        plan
    }

    /// 明文已按 `plan` 收进 `out`，共 `len` 字节。`now` 必须与排版时相同
    pub fn commit(&mut self, plan: &Plan, mut len: usize, now: u64, out: &mut Buffer) {
        out.grow(plan.end());
        let mut end = 0;
        for &(start, mut layout) in &plan.records[..plan.count] {
            if len == 0 {
                break;
            }
            self.pace.next_limit(&self.profile, now);
            if len < layout.payload {
                // 最后一条没装满：填充长度取决于载荷长度，要重新排，可能比原先还长
                let from = start + layout.body();
                layout = self.layout(self.pace.seq, layout.salt_block > 0, len);
                out.grow((start + layout.len()).saturating_sub(out.len()));
                out.copy_within(from..from + len, start + layout.body());
            }
            len -= layout.payload;
            end = start + layout.len();
            self.seal(layout, &mut out[start..end]);
        }
        out.truncate(end);
    }

    fn layout(&self, seq: u32, with_salt: bool, payload: usize) -> Layout {
        let salt_block = if with_salt {
            self.profile.salt_block()
        } else {
            0
        };
        let prefix = self.profile.prefix_len(seq);
        let padding = self.profile.padding_len(seq, payload, prefix, salt_block);
        Layout {
            salt_block,
            prefix,
            padding,
            payload,
        }
    }

    fn record(&mut self, head: &[u8], data: &[u8], out: &mut Buffer) {
        let layout = self.layout(self.pace.seq, self.salt.is_some(), head.len() + data.len());
        let record = out.grow(layout.len());
        let (a, b) = record[layout.body()..][..layout.payload].split_at_mut(head.len());
        a.copy_from_slice(head);
        b.copy_from_slice(data);
        self.seal(layout, record);
    }

    /// 载荷已在 `record` 里的最终位置；写好其余各段并加密
    fn seal(&mut self, layout: Layout, record: &mut [u8]) {
        let seq = self.pace.seq;
        self.pace.seq = seq.wrapping_add(1);
        let (salt_block, rest) = record.split_at_mut(layout.salt_block);
        let (prefix, rest) = rest.split_at_mut(layout.prefix);
        let (header, rest) = rest.split_at_mut(HEADER_LEN);
        let (padding, body) = rest.split_at_mut(layout.padding);

        if let Some(salt) = self.salt.take() {
            self.profile.write_salt(&salt, salt_block);
        }
        self.profile.fill(seq, prefix);
        header[..3].copy_from_slice(&[VERSION, 0, 0]);
        header[3..5].copy_from_slice(&(layout.padding as u16).to_be_bytes());
        header[5..7].copy_from_slice(&(layout.payload as u16).to_be_bytes());
        self.cipher.seal(prefix, header);
        self.profile.fill(seq, padding);
        if layout.payload > 0 {
            self.cipher.seal(padding, body);
            self.profile.mix(seq, padding, body);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// 明文在输入里的位置
    Data(Range<usize>),
    /// 对端结束了这个方向
    End,
}

/// 一个方向的解码器
pub struct Decoder {
    profile: Arc<Profile>,
    cipher: Option<Cipher>,
    salt: [u8; SALT_LEN],
    seq: u32,
    /// 头已解开、正在等的记录：填充与载荷的长度
    pending: Option<(usize, usize)>,
}

impl Decoder {
    pub fn new(profile: Arc<Profile>) -> Self {
        Self {
            profile,
            cipher: None,
            salt: [0; SALT_LEN],
            seq: 0,
            pending: None,
        }
    }

    /// 对端用的盐。解开过至少一条记录的头之后才有，即对端确实知道 PSK
    pub fn salt(&self) -> Option<&[u8; SALT_LEN]> {
        (self.seq > 0 || self.pending.is_some()).then_some(&self.salt)
    }

    /// 是否已解开一条记录的头、还在等它剩下的部分
    pub fn is_mid_record(&self) -> bool {
        self.pending.is_some()
    }

    /// 从 `input` 开头解出至多一条记录，原地解密。返回用掉的字节数；
    /// 事件为空表示要更多数据，这时也可能已用掉一部分。出错后不能再用
    pub fn decode(&mut self, input: &mut [u8]) -> Result<(usize, Option<Event>), Error> {
        let mut at = 0;
        let cipher = if let Some(cipher) = &mut self.cipher {
            cipher
        } else {
            at = self.profile.salt_block();
            let Some(block) = input.get(..at) else {
                return Ok((0, None));
            };
            self.salt = self.profile.read_salt(block);
            self.cipher.insert(Cipher::new(&self.profile, &self.salt))
        };

        let (padding, payload) = if let Some(pending) = self.pending {
            pending
        } else {
            let prefix = self.profile.prefix_len(self.seq);
            let Some(record) = input.get_mut(at..at + prefix + HEADER_LEN) else {
                return Ok((at, None));
            };
            let (prefix, header) = record.split_at_mut(prefix);
            cipher.open(prefix, header)?;
            at += prefix.len() + HEADER_LEN;
            let field = |i| usize::from(u16::from_be_bytes([header[i], header[i + 1]]));
            // 先记下来：头解得开就说明密钥对，版本不对也一样
            let pending = *self.pending.insert((field(3), field(5)));
            if header[0] != VERSION {
                return Err(Error::Version(header[0]));
            }
            pending
        };

        let body = if payload > 0 { payload + TAG_LEN } else { 0 };
        let Some(record) = input.get_mut(at..at + padding + body) else {
            return Ok((at, None));
        };
        let seq = self.seq;
        self.seq = seq.wrapping_add(1);
        self.pending = None;
        let used = at + padding + body;
        if payload == 0 {
            return Ok((used, Some(Event::End)));
        }
        let (pad, cipher_text) = record.split_at_mut(padding);
        self.profile.mix(seq, pad, cipher_text);
        cipher.open(pad, cipher_text)?;
        Ok((
            used,
            Some(Event::Data(at + padding..at + padding + payload)),
        ))
    }
}
