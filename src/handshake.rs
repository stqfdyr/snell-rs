//! 对付没有密钥的人：重放、占着连接不说话、探测。

use crate::proto::SALT_LEN;
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
use tokio::sync::oneshot;

/// 每代记这么多个盐，共留两代。协议里没有时间戳，旧流量永远解得开，只能记得久一些
const GENERATION: usize = 1 << 18;

/// 用过的盐。只记通过认证的，所以没有密钥的人填不满它。
/// 每个盐留 8 字节，足以区分
pub struct Salts {
    current: HashSet<u64>,
    previous: HashSet<u64>,
    file: Option<SaltFile>,
}

struct SaltFile {
    path: PathBuf,
    file: File,
}

impl Salts {
    pub fn in_memory() -> Self {
        Self {
            current: HashSet::new(),
            previous: HashSet::new(),
            file: None,
        }
    }

    /// 存在 `directory` 里，重启后仍然认得
    pub fn stored_in(directory: &Path) -> io::Result<Self> {
        let path = directory.join("salts");
        let previous = load(&older(&path))?;
        let current = load(&path)?;
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        // 上次写到一半的残余去掉，后面的才能对齐
        file.set_len(file.metadata()?.len() / 8 * 8)?;
        Ok(Self {
            current,
            previous,
            file: Some(SaltFile { path, file }),
        })
    }

    /// 记下一个盐；以前见过就返回 `false`
    pub fn insert(&mut self, salt: &[u8; SALT_LEN]) -> bool {
        let (&head, _) = salt.split_first_chunk().expect("a salt has 16 bytes");
        let id = u64::from_le_bytes(head);
        if self.previous.contains(&id) || !self.current.insert(id) {
            return false;
        }
        if let Err(e) = self.store(head) {
            // 磁盘出问题不该让代理停下，继续只记在内存里
            eprintln!("cannot store replay records, they will be lost on restart: {e}");
            self.file = None;
        }
        true
    }

    fn store(&mut self, id: [u8; 8]) -> io::Result<()> {
        if let Some(file) = &mut self.file {
            file.file.write_all(&id)?;
        }
        if self.current.len() >= GENERATION {
            self.previous = std::mem::take(&mut self.current);
            if let Some(file) = &mut self.file {
                fs::rename(&file.path, older(&file.path))?;
                file.file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&file.path)?;
            }
        }
        Ok(())
    }
}

fn older(path: &Path) -> PathBuf {
    path.with_extension("old")
}

fn load(path: &Path) -> io::Result<HashSet<u64>> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes
            .as_chunks()
            .0
            .iter()
            .map(|id| u64::from_le_bytes(*id))
            .collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(HashSet::new()),
        Err(e) => Err(e),
    }
}

/// 还没通过认证的连接。太多时挤掉最早的：真客户端一个来回就认证完，
/// 最早的那些几乎都是占着不说话的
pub struct Waiting {
    limit: usize,
    list: Mutex<(u64, BTreeMap<u64, oneshot::Sender<()>>)>,
}

impl Waiting {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            list: Mutex::default(),
        }
    }

    pub fn enter(&self) -> Place<'_> {
        let (sender, evicted) = oneshot::channel();
        let mut list = self.list.lock().expect("no panic while locked");
        let (next, waiting) = &mut *list;
        *next += 1;
        waiting.insert(*next, sender);
        if waiting.len() > self.limit {
            waiting.pop_first();
        }
        Place {
            waiting: self,
            id: *next,
            evicted,
        }
    }
}

pub struct Place<'a> {
    waiting: &'a Waiting,
    id: u64,
    evicted: oneshot::Receiver<()>,
}

impl Place<'_> {
    /// 被挤掉时返回
    pub async fn evicted(&mut self) {
        let _ = (&mut self.evicted).await;
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.waiting
            .list
            .lock()
            .expect("no panic while locked")
            .1
            .remove(&self.id);
    }
}
