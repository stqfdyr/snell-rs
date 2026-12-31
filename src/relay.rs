//! 在客户端与目标之间搬数据。

use crate::{
    buffer::{Buffer, READ_SIZE, take_turns},
    dial::DialError,
    inbound::Inbound,
    journal::{Request, Side},
    lock,
    proto::{Encoder, Event, Plan, Profile, REPLY_TUNNEL, SALT_LEN, error_reply},
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    future::poll_fn,
    io::{self, ErrorKind, IoSlice, IoSliceMut},
    ops::Range,
    pin::Pin,
    sync::{
        Arc, Mutex,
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
/// 断晚了只是多占几 KB，所以宁可长：连续 12 次、每次 5 分钟都没有动静
const QUIET_CHECK: Duration = Duration::from_secs(300);
const QUIET_CHECKS: u32 = 12;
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
        self.stream.write_all(encoded).await?;
        take_turns(encoded.len()).await;
        Ok(())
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
enum Stop {
    /// 已按协议了结，只是这条连接不能再用
    Done,
    Failed(Side, io::Error),
}

/// 用 `?` 传出来的都是客户端这边的错误，目标那边的逐处写明
impl From<io::Error> for Stop {
    fn from(error: io::Error) -> Self {
        Self::Failed(Side::Client, error)
    }
}

/// 转发一个请求的数据，直到两个方向都结束。返回这条连接还能不能接着用
pub async fn relay(
    inbound: &mut Inbound<'_>,
    outbound: &mut Outbound<'_>,
    mut target: TcpStream,
    early: Vec<u8>,
    reuse: bool,
    request: &Request<'_>,
) -> bool {
    let progress = Progress::default();
    let (from_target, to_target) = target.split();
    let result = tokio::select! {
        result = async {
            tokio::try_join!(
                upload(inbound, to_target, early, &progress),
                download(from_target, outbound, reuse, &progress, request),
            )
        } => result.map(|_| ()),
        stop = progress.stalled() => Err(stop),
    };
    let [up, down] = [&progress.up, &progress.down].map(|count| count.load(Relaxed));
    match result {
        Ok(()) => return true,
        // 没发过数据的多半是浏览器预先建好、没用上的连接，不算异常
        Err(Stop::Done) if up > 0 && down == 0 => request.unanswered(up),
        Err(Stop::Done) => {}
        Err(Stop::Failed(side, error)) => {
            request.failed(side, &error, up, down);
            if !progress.uploaded.load(Relaxed) {
                // 上传没有完整结束：让目标看到连接被重置，不能当成正常结束
                let _ = target.set_zero_linger();
            }
        }
    }
    false
}

/// 两个方向共用的状态
#[derive(Default)]
struct Progress {
    moves: AtomicU64,
    /// 已有一个方向结束
    half_closed: AtomicBool,
    /// 客户端发来的数据已完整结束
    uploaded: AtomicBool,
    /// 写目标时得知连接已被重置。内核只报告一次，之后读到的是 0，
    /// 看起来像正常结束，所以要记下来
    target_reset: AtomicBool,
    /// 发给目标、发给客户端的字节数
    up: AtomicU64,
    down: AtomicU64,
    /// 目标回应之前，最后一次把数据发给它的时刻。只记第一次的话，
    /// 客户端慢慢上传的时间会算到目标头上
    asked: Mutex<Option<tokio::time::Instant>>,
    /// 正在等客户端、等目标收下数据
    to_client: AtomicBool,
    to_target: AtomicBool,
}

impl Progress {
    fn moved(&self) {
        self.moves.store(self.moves.load(Relaxed) + 1, Relaxed);
    }

    fn half_close(&self) {
        self.moved();
        self.half_closed.store(true, Relaxed);
    }

    /// 记下写目标的结果，返回是否成功
    fn wrote(&self, len: usize, result: &io::Result<()>) -> bool {
        match result {
            Ok(()) if len > 0 => {
                add(&self.up, len);
                if self.down.load(Relaxed) == 0 {
                    *lock(&self.asked) = Some(tokio::time::Instant::now());
                }
            }
            Err(e) if e.kind() == ErrorKind::ConnectionReset => {
                self.target_reset.store(true, Relaxed);
            }
            _ => {}
        }
        result.is_ok()
    }

    async fn stalled(&self) -> Stop {
        let (mut before, mut quiet) = (0, 0);
        while quiet < QUIET_CHECKS {
            sleep(QUIET_CHECK).await;
            let moves = self.moves.load(Relaxed);
            let is_quiet = self.half_closed.load(Relaxed) && moves == before;
            quiet = if is_quiet { quiet + 1 } else { 0 };
            before = moves;
        }
        // 剩下的那个方向卡在哪一头：没有数据来，还是对方不收
        let side = match self.uploaded.load(Relaxed) {
            true if self.to_client.load(Relaxed) => Side::Client,
            true => Side::Target,
            false if self.to_target.load(Relaxed) => Side::Target,
            false => Side::Client,
        };
        let error = io::Error::new(ErrorKind::TimedOut, "silent since the other side finished");
        Stop::Failed(side, error)
    }
}

/// 只有一个线程在写，不必用更贵的原子加法
fn add(count: &AtomicU64, len: usize) {
    count.store(count.load(Relaxed) + len as u64, Relaxed);
}

async fn upload(
    inbound: &mut Inbound<'_>,
    mut target: WriteHalf<'_>,
    early: Vec<u8>,
    progress: &Progress,
) -> Result<(), Stop> {
    // 目标不再收数据时，它发来的内容可能还没转完，所以不算出错，只是把后面的丢掉
    progress.to_target.store(true, Relaxed);
    let mut open = progress.wrote(early.len(), &target.write_all(&early).await);
    progress.to_target.store(false, Relaxed);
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
        let len = batch.len();
        progress.to_target.store(true, Relaxed);
        open = open && progress.wrote(len, &batch.send(&mut target, inbound).await);
        progress.to_target.store(false, Relaxed);
        let ended = match last {
            Some(true) => true,
            // 没有结束记录就断开：对命令 1 这是正常情形，所以仍当作结束，
            // 除非断在一条记录中间
            Some(false) => {
                let closed = inbound.fill().await? == 0;
                if closed && inbound.is_mid_record() {
                    return Err(io::Error::from(ErrorKind::UnexpectedEof).into());
                }
                closed
            }
            None => false,
        };
        progress.moved();
        if ended {
            if open {
                let _ = target.shutdown().await;
            }
            progress.uploaded.store(true, Relaxed);
            progress.half_close();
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

    fn len(&self) -> usize {
        let ranges = &self.ranges[..self.count];
        ranges.iter().map(ExactSizeIterator::len).sum()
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
    request: &Request<'_>,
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
        let read = match read {
            Ok((_, 0)) if progress.target_reset.load(Relaxed) => {
                Err(ErrorKind::ConnectionReset.into())
            }
            read => read,
        };
        let started = head.is_empty();
        let (out, len) = match read {
            Ok(done) => done,
            Err(e) if started => {
                // 命令 5 不发结束记录就断开已足以说明；命令 1 平时也没有结束记录
                if !reuse {
                    let _ = client.cut_off().await;
                }
                return Err(Stop::Failed(Side::Target, e));
            }
            Err(e) => {
                let reason = DialError::from(io::Error::from(e.kind()));
                let reply = error_reply(reason.code, reason.message);
                let _ = client.send(&reply).await;
                return Err(Stop::Failed(Side::Target, e));
            }
        };
        if len == 0 {
            if started && reuse {
                client.end().await?;
                progress.half_close();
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
        if !started {
            request.answered(*lock(&progress.asked));
        }
        progress.to_client.store(true, Relaxed);
        client.write(&out).await?;
        progress.to_client.store(false, Relaxed);
        add(&progress.down, len);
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::Instant;

    const HOUR: Duration = Duration::from_secs(3600);

    /// 从半关闭之后最后一次动静算起，不是从连接建立算起
    #[tokio::test(start_paused = true)]
    async fn half_closed_connection_gets_the_full_idle_time() {
        let progress = Progress::default();
        let start = Instant::now();
        let events = async {
            sleep(HOUR * 5 - Duration::from_secs(10)).await;
            progress.half_close();
            sleep(HOUR / 2).await;
            progress.moved();
            std::future::pending().await
        };
        tokio::select! {
            _ = progress.stalled() => {}
            () = events => {}
        }
        let quiet = start.elapsed() - HOUR * 11 / 2;
        assert!(quiet > HOUR - Duration::from_secs(20) && quiet < HOUR * 11 / 10);
    }

    /// 一方不收数据时，不能怪另一方不发
    #[tokio::test(start_paused = true)]
    async fn silence_is_blamed_on_the_side_that_causes_it() {
        for (uploaded, blocked, want) in [
            (true, false, Side::Target),
            (true, true, Side::Client),
            (false, false, Side::Client),
            (false, true, Side::Target),
        ] {
            let progress = Progress::default();
            progress.half_close();
            progress.uploaded.store(uploaded, Relaxed);
            let writing = if uploaded {
                &progress.to_client
            } else {
                &progress.to_target
            };
            writing.store(blocked, Relaxed);
            let Stop::Failed(side, _) = progress.stalled().await else {
                panic!("not reported")
            };
            assert_eq!(side, want, "uploaded {uploaded}, blocked {blocked}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn open_connection_may_stay_idle() {
        let progress = Progress::default();
        let result = tokio::time::timeout(HOUR * 1000, progress.stalled()).await;
        assert!(result.is_err());
    }
}
