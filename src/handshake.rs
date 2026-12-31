//! 对付没有密钥的人：重放、占着连接不说话、探测。

use crate::{lock, log::log, proto::SALT_LEN};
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
    /// 文件里完整写好的部分有多长
    len: u64,
    /// 还没写进去的
    unsaved: Vec<u8>,
    /// 上一次没写成
    failing: bool,
    /// 日志里说过的是不是没写成。只在变化时说一声，免得刷屏
    reported: bool,
}

impl SaltFile {
    fn open(path: PathBuf) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let len = file.metadata()?.len() / 8 * 8;
        // 上次写到一半的残余去掉，后面的才能对齐
        file.set_len(len)?;
        Ok(Self {
            len,
            path,
            file,
            unsaved: Vec::new(),
            failing: false,
            reported: false,
        })
    }

    /// 磁盘出问题不该让代理停下：写不进去的留着，下次一起写
    fn store(&mut self, id: [u8; 8]) {
        self.unsaved.extend(id);
        let result = self.flush();
        self.failing = result.is_err();
        if self.failing != self.reported {
            let written = match result {
                Ok(()) => log(format_args!("replay records are stored again")),
                Err(e) => log(format_args!(
                    "cannot store replay records, will keep trying: {e}"
                )),
            };
            // 日志没写成就下次再说
            if written {
                self.reported = self.failing;
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.failing {
            self.file.set_len(self.len)?;
        }
        if let Err(e) = self.file.write_all(&self.unsaved) {
            // 可能写进了一部分
            let _ = self.file.set_len(self.len);
            return Err(e);
        }
        self.len += self.unsaved.len() as u64;
        self.unsaved.clear();
        Ok(())
    }

    /// 现有文件改作上一代，另开一个
    fn rotate(&mut self) {
        // 一直写不进去时也只留两代，与内存里一样
        let excess = self.unsaved.len().saturating_sub(2 * GENERATION * 8);
        self.unsaved.drain(..excess);
        let result =
            fs::rename(&self.path, older(&self.path)).and_then(|()| Self::open(self.path.clone()));
        match result {
            Ok(new) => {
                let unsaved = std::mem::take(&mut self.unsaved);
                *self = Self {
                    unsaved,
                    failing: self.failing,
                    reported: self.reported,
                    ..new
                };
            }
            // 接着写原来的文件，只是多占些地方
            Err(e) => {
                log(format_args!("cannot rotate replay records: {e}"));
            }
        }
    }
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
        Ok(Self {
            previous: load(&older(&path))?,
            current: load(&path)?,
            file: Some(SaltFile::open(path)?),
        })
    }

    /// 记下一个盐；以前见过就返回 `false`
    pub fn insert(&mut self, salt: &[u8; SALT_LEN]) -> bool {
        let (&head, _) = salt.split_first_chunk().expect("a salt has 16 bytes");
        let id = u64::from_le_bytes(head);
        if self.previous.contains(&id) || !self.current.insert(id) {
            return false;
        }
        if let Some(file) = &mut self.file {
            file.store(head);
        }
        if self.current.len() >= GENERATION {
            self.previous = std::mem::take(&mut self.current);
            if let Some(file) = &mut self.file {
                file.rotate();
            }
        }
        true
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
        let mut list = lock(&self.list);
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
        lock(&self.waiting.list).1.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn salt(n: usize) -> [u8; SALT_LEN] {
        let mut salt = [0; SALT_LEN];
        salt[..8].copy_from_slice(&n.to_le_bytes());
        salt
    }

    /// 重启、换代、上次写到一半，都不丢已经记下的盐
    #[test]
    fn remembers_salts_across_restarts_and_generations() {
        let directory = std::env::temp_dir().join(format!("snell-rs-salts-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let open = || Salts::stored_in(&directory).unwrap();

        let mut salts = open();
        assert!(salts.insert(&salt(0)));
        assert!(!salts.insert(&salt(0)));
        drop(salts);
        let mut torn = OpenOptions::new()
            .append(true)
            .open(directory.join("salts"))
            .unwrap();
        torn.write_all(&[1, 2, 3]).unwrap();

        let mut salts = open();
        assert!(!salts.insert(&salt(0)));
        for n in 1..GENERATION + 10 {
            assert!(salts.insert(&salt(n)));
        }
        drop(salts);
        let mut salts = open();
        for n in [0, 1, GENERATION - 1, GENERATION, GENERATION + 9] {
            assert!(!salts.insert(&salt(n)), "{n}");
        }
        for n in GENERATION + 10..GENERATION * 2 {
            assert!(salts.insert(&salt(n)));
        }
        // 只留两代，更早的忘掉，占用因此有上限
        assert!(salts.insert(&salt(0)));
        assert!(!salts.insert(&salt(GENERATION)));
        fs::remove_dir_all(&directory).unwrap();
    }

    /// 写不进磁盘期间的盐也不丢，恢复后补写
    #[test]
    fn stores_salts_once_the_disk_recovers() {
        let directory = std::env::temp_dir().join(format!("snell-rs-disk-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("salts");
        let mut salts = Salts::stored_in(&directory).unwrap();
        assert!(salts.insert(&salt(1)));

        // 只读的文件写不进去
        let working = std::mem::replace(
            &mut salts.file.as_mut().unwrap().file,
            File::open(&path).unwrap(),
        );
        for n in 2..5 {
            assert!(salts.insert(&salt(n)));
        }
        assert!(!Salts::stored_in(&directory).unwrap().current.contains(&2));

        salts.file.as_mut().unwrap().file = working;
        assert!(salts.insert(&salt(5)));
        let mut salts = Salts::stored_in(&directory).unwrap();
        assert!((1..6).all(|n| !salts.insert(&salt(n))));
        fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn evicts_the_oldest_waiting_connection() {
        let waiting = Waiting::new(2);
        let (mut first, second) = (waiting.enter(), waiting.enter());
        drop(second);
        let mut third = waiting.enter();
        let pending = |place: &mut Place<'_>| {
            place
                .evicted
                .try_recv()
                .is_err_and(|e| e == oneshot::error::TryRecvError::Empty)
        };
        assert!(pending(&mut first));
        let mut fourth = waiting.enter();
        first.evicted().await;
        assert!(pending(&mut third) && pending(&mut fourth));
    }
}
