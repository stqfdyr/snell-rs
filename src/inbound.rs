//! 从客户端收记录。

use crate::{
    buffer::{Buffer, READ_SIZE, take_turns},
    proto::{self, Decoder, Event},
};
use std::{
    future::poll_fn,
    io,
    ops::Range,
    pin::Pin,
    task::{Poll, ready},
};
use tokio::{
    io::{AsyncRead, ReadBuf},
    net::tcp::ReadHalf,
};

pub struct Inbound<'a> {
    stream: ReadHalf<'a>,
    pub decoder: Decoder,
    data: Buffer,
    /// `data` 里已经处理到哪
    at: usize,
    /// 等数据期间大缓冲还给池，没处理完的一小段放在这里
    parked: Vec<u8>,
}

impl<'a> Inbound<'a> {
    pub fn new(stream: ReadHalf<'a>, decoder: Decoder) -> Self {
        Self {
            stream,
            decoder,
            data: Buffer::default(),
            at: 0,
            parked: Vec::new(),
        }
    }

    /// 解出下一条已收全的记录。数据的位置用 `bytes` 取，到下一次 `fill` 或 `park` 为止有效
    pub fn decode(&mut self) -> Result<Option<Event>, proto::Error> {
        self.unpark();
        let (used, event) = self.decoder.decode(&mut self.data[self.at..])?;
        let start = self.at;
        self.at += used;
        Ok(event.map(|event| match event {
            Event::Data(range) => Event::Data(range.start + start..range.end + start),
            Event::End => Event::End,
        }))
    }

    pub fn bytes(&self, range: Range<usize>) -> &[u8] {
        &self.data[range]
    }

    /// 收一次，返回收到多少；0 表示对端关闭
    pub async fn fill(&mut self) -> io::Result<usize> {
        let len = poll_fn(|cx| {
            self.unpark();
            self.data.discard(self.at);
            self.at = 0;
            let mut space = ReadBuf::new(self.data.spare(READ_SIZE));
            // 用 poll_read 而不是 try_read：没收满时 tokio 知道已经收空，省一次落空的系统调用
            let result = Pin::new(&mut self.stream).poll_read(cx, &mut space);
            let len = space.filled().len();
            if result.is_pending() {
                self.park();
            }
            ready!(result)?;
            self.data.grow(len);
            Poll::Ready(io::Result::Ok(len))
        })
        .await?;
        take_turns(len).await;
        Ok(len)
    }

    /// 对端关闭时，最后一条记录是否没有收全
    pub fn is_mid_record(&self) -> bool {
        self.decoder.is_mid_record() || self.at < self.data.len()
    }

    /// 等下一条记录；`None` 表示对端关闭
    pub async fn next(&mut self) -> io::Result<Option<Event>> {
        loop {
            match self.decode() {
                Ok(None) if self.fill().await? == 0 => return Ok(None),
                Ok(None) => {}
                Ok(event) => return Ok(event),
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            }
        }
    }

    /// 收下并丢弃，直到对端关闭
    pub async fn discard(&mut self) -> io::Result<()> {
        loop {
            self.at = self.data.len();
            if self.fill().await? == 0 {
                return Ok(());
            }
        }
    }

    /// 把大缓冲还给池
    pub fn park(&mut self) {
        if self.data.is_unallocated() {
            return;
        }
        let data = std::mem::take(&mut self.data);
        let rest = &data[self.at..];
        if rest.is_empty() {
            // 对端停在记录边界上，多半要空闲了，不占内存
            self.parked = Vec::new();
        } else {
            self.parked.extend_from_slice(rest);
        }
        self.at = 0;
    }

    fn unpark(&mut self) {
        if self.data.is_unallocated() {
            self.data = Buffer::take();
            self.data
                .grow(self.parked.len())
                .copy_from_slice(&self.parked);
            // 数据不断时每次都会走到这里，所以留着内存下次用
            self.parked.clear();
        }
    }
}
