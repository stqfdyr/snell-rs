//! 收发用的大缓冲，按线程复用。只在真正收发时借用，空闲连接不占。

use std::{
    cell::RefCell,
    ops::{Deref, DerefMut},
};

/// 一次最多收这么多。再大只在几 Gbit/s 以上省 CPU，却让一条满速的连接占住线程更久、
/// 对方收得慢时压着更多内存
pub const READ_SIZE: usize = 64 << 10;
/// 收满一次的明文加上记录头、填充和标签，一般够用；不够会自动加长
const CAPACITY: usize = READ_SIZE + READ_SIZE / 2;
/// 每线程留着备用的缓冲个数
const KEEP: usize = 8;

/// 刚搬完 `len` 字节。搬得多说明后面还有，先让别的连接走一轮：
/// tokio 自己要等 128 次收发才换人，满速时那是几十毫秒
pub async fn take_turns(len: usize) {
    if len >= READ_SIZE / 2 {
        tokio::task::yield_now().await;
    }
}

thread_local! {
    static POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// 解引用得到有效内容。其后的空间已初始化（可能是旧数据），取用时不必清零。
#[derive(Default)]
pub struct Buffer {
    memory: Vec<u8>,
    len: usize,
}

impl Buffer {
    pub fn take() -> Self {
        let memory = POOL
            .with_borrow_mut(Vec::pop)
            .unwrap_or_else(|| vec![0; CAPACITY]);
        Self { memory, len: 0 }
    }

    /// 追加 `n` 字节并返回这一段；里面可能是旧数据，调用方必须写满
    pub fn grow(&mut self, n: usize) -> &mut [u8] {
        let start = self.len;
        self.reserve(n);
        self.len += n;
        &mut self.memory[start..self.len]
    }

    /// 有效内容之后的 `n` 字节空间，不改变长度
    pub fn spare(&mut self, n: usize) -> &mut [u8] {
        self.reserve(n);
        &mut self.memory[self.len..self.len + n]
    }

    /// 去掉开头的 `n` 字节
    pub fn discard(&mut self, n: usize) {
        if n > 0 {
            self.memory.copy_within(n..self.len, 0);
            self.len -= n;
        }
    }

    /// 是不是还没借到内存的空壳（`default` 得到的）
    pub fn is_unallocated(&self) -> bool {
        self.memory.is_empty()
    }

    pub fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }

    fn reserve(&mut self, n: usize) {
        if self.memory.len() < self.len + n {
            self.memory.resize(self.len + n, 0);
        }
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        let memory = std::mem::take(&mut self.memory);
        if memory.is_empty() {
            return;
        }
        // 线程退出时池可能已经销毁，那就直接释放
        let _ = POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < KEEP {
                pool.push(memory);
            }
        });
    }
}

impl Deref for Buffer {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.memory[..self.len]
    }
}

impl DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.memory[..self.len]
    }
}
