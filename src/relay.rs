//! 在客户端与目标之间搬数据。

use crate::{
    buffer::{Buffer, READ_SIZE},
    dial::DialError,
    inbound::Inbound,
    proto::{Encoder, Event, Plan, Profile, REPLY_TUNNEL, SALT_LEN, error_reply},
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    future::poll_fn,
    io::{self, ErrorKind, IoSlice, IoSliceMut},
    ops::Range,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    task::{Poll, ready},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{
        TcpStream,
        tcp::{ReadHalf, WriteHalf},
    },
    time::sleep,
};

/// 一方已经结束、另一方又这么久没有动静，就不再等。断早了会弄坏处理得慢的请求，
/// 断晚了只是多占几 KB，所以宁可长
const HALF_CLOSED_IDLE: Duration = Duration::from_secs(3600);
/// 一次最多合并发送这么多条记录
const BATCH: usize = 24;

/// 发给客户端的方向。编码器在第一次要发时才建
pub struct Outbound<'a> {
    stream: WriteHalf<'a>,
    profile: Arc<Profile>,
    encoder: Option<Encoder>,
    start: Instant,
}

impl<'a> Outbound<'a> {
    pub fn new(stream: WriteHalf<'a>, profile: Arc<Profile>) -> Self {
        Self {
            stream,
            profile,
            encoder: None,
            start: Instant::now(),
        }
    }

    /// 编码器只关心过了多少秒
    pub fn now(&self) -> u64 {
        self.start.elapsed().as_secs()
    }

    pub fn encoder(&mut self) -> &mut Encoder {
        self.encoder.get_or_insert_with(|| {
            let mut salt = [0; SALT_LEN];
            SystemRandom::new()
                .fill(&mut salt)
                .expect("kernel randomness is always available");
            Encoder::new(self.profile.clone(), salt)
        })
    }

    pub async fn write(&mut self, encoded: &[u8]) -> io::Result<()> {
        self.stream.write_all(encoded).await
    }

    pub async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        let now = self.now();
        let mut out = Buffer::take();
        self.encoder().data(&[], data, now, &mut out);
        self.write(&out).await
    }

    pub async fn close(&mut self) {
        let _ = self.stream.shutdown().await;
    }

    async fn end(&mut self) -> io::Result<()> {
        let now = self.now();
        let mut out = Buffer::take();
        self.encoder().end(now, &mut out);
        self.write(&out).await
    }

    /// 发一条不完整的记录，客户端由此知道后面的数据丢了
    async fn cut_off(&mut self) -> io::Result<()> {
        let now = self.now();
        let mut out = Buffer::take();
        self.encoder().data(&[], &[0], now, &mut out);
        self.write(&out[..out.len() - 1]).await
    }
}

/// 一个请求为什么不再继续
pub enum Stop {
    /// 已按协议了结，只是这条连接不能再用
    Done,
    Failed(io::Error),
}

impl From<io::Error> for Stop {
    fn from(error: io::Error) -> Self {
        Self::Failed(error)
    }
}

/// 转发一个请求的数据，直到两个方向都结束。成功表示这条连接还能接着用
pub async fn relay(
    inbound: &mut Inbound<'_>,
    outbound: &mut Outbound<'_>,
    mut target: TcpStream,
    early: Vec<u8>,
    reuse: bool,
) -> Result<(), Stop> {
    let progress = Progress::default();
    let (from_target, to_target) = target.split();
    let result = tokio::select! {
        result = async {
            tokio::try_join!(
                upload(inbound, to_target, early, &progress),
                download(from_target, outbound, reuse, &progress),
            )
        } => result.map(|_| ()),
        error = progress.stalled() => Err(error.into()),
    };
    if let Err(Stop::Failed(e)) = &result
        && e.kind() == ErrorKind::InvalidData
    {
        // 客户端的数据被改过：让目标看到连接被重置，不能当成正常结束
        target.set_zero_linger()?;
    }
    result
}

/// 用来判断连接是否还活着
#[derive(Default)]
struct Progress {
    moves: AtomicU64,
    half_closed: AtomicBool,
}

impl Progress {
    fn moved(&self) {
        self.moves.store(self.moves.load(Relaxed) + 1, Relaxed);
    }

    async fn stalled(&self) -> io::Error {
        loop {
            let before = self.moves.load(Relaxed);
            sleep(HALF_CLOSED_IDLE).await;
            if self.half_closed.load(Relaxed) && self.moves.load(Relaxed) == before {
                return io::Error::new(ErrorKind::TimedOut, "half-closed connection went idle");
            }
        }
    }
}

async fn upload(
    inbound: &mut Inbound<'_>,
    mut target: WriteHalf<'_>,
    early: Vec<u8>,
    progress: &Progress,
) -> Result<(), Stop> {
    // 目标不再收数据时，它发来的内容可能还没转完，所以不算出错，只是把后面的丢掉
    let mut open = target.write_all(&early).await.is_ok();
    drop(early);
    loop {
        let mut batch = Batch::default();
        let last = loop {
            match inbound
                .decode()
                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?
            {
                Some(Event::Data(range)) => {
                    if batch.push(range) {
                        break None;
                    }
                }
                Some(Event::End) => break Some(true),
                None => break Some(false),
            }
        };
        open = open && batch.send(&mut target, inbound).await.is_ok();
        let ended = match last {
            Some(true) => true,
            // 没有结束记录就断开：对命令 1 这是正常情形，所以仍当作结束
            Some(false) => inbound.fill().await? == 0,
            None => false,
        };
        progress.moved();
        if ended {
            if open {
                let _ = target.shutdown().await;
            }
            progress.half_closed.store(true, Relaxed);
            return Ok(());
        }
    }
}

/// 一批解出来的数据在接收缓冲里的位置
#[derive(Default)]
struct Batch {
    ranges: [Range<usize>; BATCH],
    count: usize,
}

impl Batch {
    /// 返回是否已满
    fn push(&mut self, range: Range<usize>) -> bool {
        self.ranges[self.count] = range;
        self.count += 1;
        self.count == BATCH
    }

    /// 合并成尽量少的系统调用发出
    async fn send(&mut self, target: &mut WriteHalf<'_>, inbound: &Inbound<'_>) -> io::Result<()> {
        let mut rest = &mut self.ranges[..self.count];
        poll_fn(|cx| {
            while !rest.is_empty() {
                let mut slices = [IoSlice::new(&[]); BATCH];
                for (slice, range) in slices.iter_mut().zip(rest.iter()) {
                    *slice = IoSlice::new(inbound.bytes(range.clone()));
                }
                let slices = &slices[..rest.len()];
                let mut sent = ready!(Pin::new(&mut *target).poll_write_vectored(cx, slices))?;
                if sent == 0 {
                    return Poll::Ready(Err(ErrorKind::WriteZero.into()));
                }
                while sent > 0 {
                    let step = sent.min(rest[0].len());
                    rest[0].start += step;
                    sent -= step;
                    if rest[0].is_empty() {
                        rest = &mut std::mem::take(&mut rest)[1..];
                    }
                }
            }
            Poll::Ready(Ok(()))
        })
        .await
    }
}

async fn download(
    mut target: ReadHalf<'_>,
    client: &mut Outbound<'_>,
    reuse: bool,
    progress: &Progress,
) -> Result<(), Stop> {
    // 应答字节与第一段数据合在一条记录里
    let mut head: &[u8] = &[REPLY_TUNNEL];
    let mut busy = false;
    loop {
        let read = if busy {
            read_in_place(&target, client)
        } else {
            Ok(None)
        };
        let read = match read {
            Ok(None) => read_and_encode(&mut target, client, head).await,
            Ok(Some(done)) => Ok(done),
            Err(e) => Err(e),
        };
        let started = head.is_empty();
        let (out, len) = match read {
            Ok(done) => done,
            Err(e) if started => {
                // 命令 5 不发结束记录就断开已足以说明；命令 1 平时也没有结束记录
                if !reuse {
                    client.cut_off().await?;
                }
                return Err(e.into());
            }
            Err(e) => {
                let DialError { code, message } = e.into();
                client.send(&error_reply(code, message)).await?;
                return Err(Stop::Done);
            }
        };
        if len == 0 {
            if started && reuse {
                client.end().await?;
                progress.half_closed.store(true, Relaxed);
                return Ok(());
            }
            if !started {
                let (code, message) = if reuse {
                    (0x65, "Remote EOF")
                } else {
                    (0xff, "end of file")
                };
                client.send(&error_reply(code, message)).await?;
            }
            // 与官方一致：不等客户端发完
            return Err(Stop::Done);
        }
        progress.moved();
        client.write(&out).await?;
        head = &[];
        busy = len >= READ_SIZE / 2;
    }
}

/// 收一次并编码。等数据期间不占大缓冲
async fn read_and_encode(
    target: &mut ReadHalf<'_>,
    client: &mut Outbound<'_>,
    head: &[u8],
) -> io::Result<(Buffer, usize)> {
    let data = poll_fn(|cx| {
        let mut data = Buffer::take();
        let mut space = ReadBuf::new(data.spare(READ_SIZE));
        ready!(Pin::new(&mut *target).poll_read(cx, &mut space))?;
        let len = space.filled().len();
        data.grow(len);
        Poll::Ready(io::Result::Ok(data))
    })
    .await?;
    let now = client.now();
    let mut out = Buffer::take();
    if !data.is_empty() {
        client.encoder().data(head, &data, now, &mut out);
    }
    Ok((out, data.len()))
}

/// 先排好记录，把数据直接收到最终位置，省一次拷贝。只在数据多时划算。
/// `None` 表示眼下没有数据
fn read_in_place(
    target: &ReadHalf<'_>,
    client: &mut Outbound<'_>,
) -> io::Result<Option<(Buffer, usize)>> {
    let now = client.now();
    let encoder = client.encoder();
    let mut out = Buffer::take();
    let plan = encoder.plan(READ_SIZE, now);
    let len = {
        let mut slots: [IoSliceMut<'_>; Plan::MAX] =
            std::array::from_fn(|_| IoSliceMut::new(&mut []));
        let count = plan.slots(&mut out, &mut slots);
        match target.try_read_vectored(&mut slots[..count]) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(None),
            result => result?,
        }
    };
    encoder.commit(&plan, len, now, &mut out);
    Ok(Some((out, len)))
}
