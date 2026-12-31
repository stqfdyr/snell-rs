//! 启动被测服务端，并以客户端身份逐字节地与它对话。

use snell_rs::{
    buffer::Buffer,
    proto::{Decoder, Encoder, Event, Profile, SALT_LEN},
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    process::{Child, Command},
    time::{sleep, timeout},
};

pub const WAIT: Duration = Duration::from_secs(5);

/// 每个测试独占一个 127.x.y.z，端口固定，不会互相抢
pub fn own_ip() -> Ipv4Addr {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed) + (std::process::id() << 7);
    // 不同的编号必须得到不同的地址，否则会连到别的测试的服务端
    let part = |n: u32| (n % 254 + 1) as u8;
    Ipv4Addr::new(127, part(n / 254 / 254), part(n / 254), part(n))
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    let rng = ring::rand::SystemRandom::new();
    ring::rand::SecureRandom::fill(&rng, &mut out).unwrap();
    out
}

/// 服务端的日志写到哪
#[derive(Clone, Copy)]
pub enum Log {
    /// 不看。设了 `SNELL_LOG` 时显示在终端上
    Ignored,
    /// 存成文件，用 `Server::log` 取
    Kept,
    /// 读日志的一端已经不在，每次写都会出错
    Broken,
    /// 管道是满的，也没有人读，照常写就会一直等
    Full,
}

#[derive(Clone, Copy)]
pub struct Setup {
    pub log: Log,
    pub verbose: bool,
    /// 只许打开这么多个描述符
    pub files: Option<u32>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            log: Log::Ignored,
            verbose: false,
            files: None,
        }
    }
}

pub struct Server {
    pub addr: SocketAddr,
    pub profile: Arc<Profile>,
    program: PathBuf,
    setup: Setup,
    /// 放配置和防重放记录
    pub directory: PathBuf,
    child: Child,
}

impl Server {
    /// `options` 是追加到配置里的行
    pub async fn start(program: PathBuf, options: &str) -> Self {
        Self::start_as(program, options, Setup::default()).await
    }

    pub async fn start_as(program: PathBuf, options: &str, setup: Setup) -> Self {
        let addr = SocketAddr::from((own_ip(), 7000));
        let psk: String = random::<16>().iter().map(|b| format!("{b:02x}")).collect();
        let directory = std::env::temp_dir().join(format!("snell-test-{psk}"));
        std::fs::create_dir(&directory).unwrap();
        let text =
            format!("[snell-server]\nlisten = {addr}\npsk = {psk}\nmode = default\n{options}\n");
        std::fs::write(directory.join("snell.conf"), text).unwrap();
        let child = spawn(&program, &directory, setup).await;
        let mut server = Self {
            addr,
            profile: Arc::new(Profile::new(psk.as_bytes())),
            program,
            setup,
            directory,
            child,
        };
        server.ready().await;
        server
    }

    async fn ready(&mut self) {
        for _ in 0..250 {
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "the server exited after starting"
            );
            if TcpStream::connect(self.addr).await.is_ok() {
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
        panic!("the server did not start");
    }

    pub async fn restart(&mut self) {
        self.child.kill().await.unwrap();
        self.child = spawn(&self.program, &self.directory, self.setup).await;
        self.ready().await;
    }

    /// 到目前为止的日志。密钥无论如何不能出现在里面
    pub fn log(&self) -> String {
        let log = std::fs::read_to_string(self.directory.join("log")).unwrap();
        let config = std::fs::read_to_string(self.directory.join("snell.conf")).unwrap();
        let psk = config.lines().find_map(|line| line.strip_prefix("psk = "));
        assert!(!log.contains(psk.unwrap()), "the log contains the key");
        log
    }

    /// 等到有一行同时含有这些内容
    pub async fn logged(&self, parts: &[&str]) -> String {
        let start = std::time::Instant::now();
        while start.elapsed() < WAIT {
            let log = self.log();
            let mut lines = log.lines();
            if let Some(line) = lines.find(|line| parts.iter().all(|part| line.contains(part))) {
                return line.to_owned();
            }
            sleep(Duration::from_millis(20)).await;
        }
        panic!("no line with {parts:?} in:\n{}", self.log());
    }

    /// 让整个进程停这么久
    pub async fn freeze(&self, time: Duration) {
        let pid = self.child.id().unwrap().to_string();
        for (signal, wait) in [("-STOP", time), ("-CONT", Duration::ZERO)] {
            let status = Command::new("kill").args([signal, &pid]).status().await;
            assert!(status.unwrap().success());
            sleep(wait).await;
        }
    }

    pub async fn connect(&self) -> Client {
        Client::over(TcpStream::connect(self.addr).await.unwrap(), &self.profile)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

async fn spawn(program: &Path, directory: &Path, setup: Setup) -> Child {
    let mut command = Command::new(program);
    if let Some(files) = setup.files {
        command = Command::new("sh");
        command
            .arg("-c")
            .arg(format!("ulimit -n {files}; exec \"$0\" \"$@\""))
            .arg(program);
    }
    command
        .arg("-c")
        .arg(directory.join("snell.conf"))
        .env("STATE_DIRECTORY", directory)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    if setup.verbose {
        command.arg("-v");
    }
    let mut unread = None;
    match setup.log {
        Log::Ignored if std::env::var_os("SNELL_LOG").is_some() => {}
        Log::Ignored => {
            command.stdout(Stdio::null()).stderr(Stdio::null());
        }
        Log::Kept => {
            let mut file = std::fs::OpenOptions::new();
            let file = file.create(true).append(true).open(directory.join("log"));
            command.stderr(file.unwrap());
        }
        Log::Broken => {
            command.stderr(full_pipe().await.0);
        }
        Log::Full => {
            let (writer, reader) = full_pipe().await;
            command.stderr(writer);
            unread = Some(reader);
        }
    }
    let child = command.spawn().unwrap();
    // 读端要一直开着，否则写的一方会出错而不是等
    std::mem::forget(unread);
    child
}

/// 已经写满的管道
async fn full_pipe() -> (Stdio, tokio::net::unix::pipe::Receiver) {
    let (writer, reader) = tokio::net::unix::pipe::pipe().unwrap();
    // 不先等它可写，tokio 会以为它写不进去，结果一个字节都没写
    writer.writable().await.unwrap();
    while writer.try_write(&[b'x'; 4096]).is_ok() {}
    (writer.into_blocking_fd().unwrap().into(), reader)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Got {
    Data(Vec<u8>),
    /// 对端正常结束这个方向
    End,
    /// TCP 关闭，但没有结束记录
    Closed,
    /// TCP 关闭在一条记录中间
    CutOff,
    Reset,
    Nothing,
}

pub struct Client {
    pub stream: TcpStream,
    encoder: Encoder,
    decoder: Decoder,
    received: Vec<u8>,
}

impl Client {
    pub fn over(stream: TcpStream, profile: &Arc<Profile>) -> Self {
        stream.set_nodelay(true).unwrap();
        Self {
            stream,
            encoder: Encoder::new(profile.clone(), random::<SALT_LEN>()),
            decoder: Decoder::new(profile.clone()),
            received: Vec::new(),
        }
    }

    /// 只编码不发送
    pub fn encode(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Buffer::take();
        self.encoder.data(&[], data, 1, &mut out);
        out.to_vec()
    }

    pub fn encode_end(&mut self) -> Vec<u8> {
        let mut out = Buffer::take();
        self.encoder.end(1, &mut out);
        out.to_vec()
    }

    pub fn encode_datagram(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Buffer::take();
        self.encoder.datagram(&[], data, 1, &mut out);
        out.to_vec()
    }

    pub async fn send(&mut self, data: &[u8]) {
        let wire = self.encode(data);
        self.stream.write_all(&wire).await.unwrap();
    }

    pub async fn end(&mut self) {
        let wire = self.encode_end();
        self.stream.write_all(&wire).await.unwrap();
    }

    pub async fn next(&mut self) -> Got {
        self.next_within(WAIT).await
    }

    pub async fn next_within(&mut self, wait: Duration) -> Got {
        next(
            &mut self.stream,
            &mut self.decoder,
            &mut self.received,
            wait,
        )
        .await
    }

    /// 一边发 `wire` 一边收，直到第一个不是数据的事件。发没发完由对端核对
    pub async fn exchange(&mut self, wire: &[u8]) -> (Vec<u8>, Got) {
        let (mut reader, mut writer) = self.stream.split();
        let mut all = Vec::new();
        let receive = async {
            loop {
                match next(&mut reader, &mut self.decoder, &mut self.received, WAIT).await {
                    Got::Data(data) => all.extend(data),
                    other => return other,
                }
            }
        };
        let (_, end) = tokio::join!(writer.write_all(wire), receive);
        (all, end)
    }

    /// 收到第一个不是数据的事件为止
    pub async fn rest(&mut self) -> (Vec<u8>, Got) {
        let mut all = Vec::new();
        loop {
            match self.next().await {
                Got::Data(data) => all.extend(data),
                other => return (all, other),
            }
        }
    }
}

async fn next(
    stream: &mut (impl AsyncRead + Unpin),
    decoder: &mut Decoder,
    received: &mut Vec<u8>,
    wait: Duration,
) -> Got {
    loop {
        let (used, event) = decoder
            .decode(received)
            .expect("undecodable record from the server");
        let got = event.map(|event| match event {
            Event::Data(range) => Got::Data(received[range].to_vec()),
            Event::End => Got::End,
        });
        received.drain(..used);
        if let Some(got) = got {
            return got;
        }
        match timeout(wait, stream.read_buf(received)).await {
            Err(_) => return Got::Nothing,
            Ok(Ok(0)) if received.is_empty() => return Got::Closed,
            Ok(Ok(0)) => return Got::CutOff,
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return Got::Reset,
        }
    }
}

/// 连接请求；`command` 1 为一次性，5 为可复用
pub fn connect(command: u8, host: &str, port: u16) -> Vec<u8> {
    let mut out = vec![1, command, 0, host.len() as u8];
    out.extend(host.as_bytes());
    out.extend(port.to_be_bytes());
    out
}
