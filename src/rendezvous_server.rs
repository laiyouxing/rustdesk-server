use crate::common::*;
use crate::peer::*;
use hbb_common::bytes::BufMut;
use hbb_common::{
    allow_err, bail,
    bytes::{Bytes, BytesMut},
    bytes_codec::BytesCodec,
    config,
    futures::future::join_all,
    futures_util::{
        sink::SinkExt,
        stream::{SplitSink, StreamExt},
    },
    log,
    protobuf::{Message as _, MessageField},
    rendezvous_proto::{
        register_pk_response::Result::{INVALID_ID_FORMAT, TOO_FREQUENT, UUID_MISMATCH},
        *,
    },
    sodiumoxide::crypto::{
        box_, box_::PublicKey, box_::SecretKey, secretbox, secretbox::Key, secretbox::Nonce, sign,
    },
    sodiumoxide::hex,
    tcp,
    tcp::Encrypt,
    tcp::{listen_any, FramedStream},
    timeout,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{mpsc, Mutex},
        time::{interval, Duration},
    },
    tokio_util::codec::Framed,
    try_into_v4,
    udp::FramedSocket,
    AddrMangle, ResultType,
};
use ipnetwork::Ipv4Network;

use crate::jwt;
use std::io::Error;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    sync::Arc,
    time::Instant,
};

#[derive(Clone, Debug)]
enum Data {
    Msg(Box<RendezvousMessage>, SocketAddr),
    RelayServers0(String),
    RelayLoads(HashMap<String, i32>),
    RelayServers(RelayServers),
    /// 从当前中继列表里剔除指定地址（管理员手动下线）。
    RelayRemove(Vec<String>),
}

const REG_TIMEOUT: i64 = 30_000;

/// 集群 agent 热更新中继列表用的发送端（在 start() 中注入）。
/// 用 once_cell 而非 OnceLock，兼容较老的 rustc。
static RELAY_UPDATE_TX: once_cell::sync::OnceCell<mpsc::UnboundedSender<Data>> =
    once_cell::sync::OnceCell::new();

/// 记录热更新通道（由 RendezvousServer::start() 调用）。
/// 该中继地址是否落在老端口区间（21115-21119）。
///
/// 地址格式可能是 `host:port` 或 `host:port:capacity`，端口恒为第 2 段。
fn relay_on_legacy_port(s: &str) -> bool {
    let port = s.split(':').nth(1).and_then(|p| p.parse::<u16>().ok());
    matches!(port, Some(21115..=21119))
}

pub fn set_relay_update_tx(tx: mpsc::UnboundedSender<Data>) {
    let _ = RELAY_UPDATE_TX.set(tx);
}

/// 供集群 agent 调用：把调度后的中继列表热更新到正在运行的 hbbs，无需重启。
///
/// 走与启动时相同的 parse_relay_servers 路径，因此 relay_servers0
/// （健康检查基准）与 relay_servers（实际下发）会一起更新。
///
/// 列表**顺序即调度优先级**：api-server 已按分数排好序，选中继时按顺序优先，
/// 不再做轮转（轮转会让"人工权重/调度权重"在选路上完全看不出效果）。
pub fn apply_relay_list(list: Vec<String>) -> bool {
    if list.is_empty() {
        return false;
    }
    match RELAY_UPDATE_TX.get() {
        Some(tx) => tx.send(Data::RelayServers0(list.join(","))).is_ok(),
        None => false,
    }
}

/// 供集群 agent 调用：从当前中继列表里剔除指定地址（管理员手动下线的中继）。
///
/// 为什么需要它：调度结果为空时 agent 按设计保留旧列表，于是"下线"永远不生效
/// （空列表分支不会去覆盖）。这里给一条**只减不增**的路径：把下线地址从保留的
/// 列表里删掉，删到空则保留原列表（避免把中继全清空导致客户端无中继可用）。
pub fn remove_relay_list(remove: Vec<String>) -> bool {
    if remove.is_empty() {
        return false;
    }
    match RELAY_UPDATE_TX.get() {
        Some(tx) => tx.send(Data::RelayRemove(remove)).is_ok(),
        None => false,
    }
}
type TcpStreamSink = SplitSink<Framed<TcpStream, BytesCodec>, Bytes>;
type WsSink = SplitSink<tokio_tungstenite::WebSocketStream<TcpStream>, tungstenite::Message>;
struct SafeWsSink {
    sink: WsSink,
    encrypt: Option<Encrypt>,
}

struct SafeTcpStreamSink {
    sink: TcpStreamSink,
    encrypt: Option<Encrypt>,
}
enum Sink {
    // TcpStream(TcpStreamSink),
    // Ws(WsSink),
    Wss(SafeWsSink),
    Tss(SafeTcpStreamSink),
}

impl Sink {
    async fn send(&mut self, msg: &RendezvousMessage) {
        if let Ok(mut bytes) = msg.write_to_bytes() {
            match self {
                // Sink::TcpStream(mut s) => allow_err!(s.send(Bytes::from(bytes)).await),
                // Sink::Ws(mut s) => allow_err!(s.send(tungstenite::Message::Binary(bytes)).await),
                Sink::Wss(s) => {
                    if let Some(key) = s.encrypt.as_mut() {
                        bytes = key.enc(&bytes);
                    }
                    allow_err!(s.sink.send(tungstenite::Message::Binary(bytes)).await)
                }
                Sink::Tss(s) => {
                    if let Some(key) = s.encrypt.as_mut() {
                        bytes = key.enc(&bytes);
                    }
                    allow_err!(s.sink.send(Bytes::from(bytes)).await)
                }
            }
        }
    }
}
type Sender = mpsc::UnboundedSender<Data>;
type Receiver = mpsc::UnboundedReceiver<Data>;
/// 中继选路游标：仅在"候选负载相同"时用于分摊，不再用于整体轮转。
///
/// 早先每收到一次 PunchHole 就 `fetch_add(1) % candidates.len()`，等于无视
/// api-server 的调度顺序轮流发——人工权重、调度权重在选路上完全看不出来。
static ROTATION_RELAY_SERVER: AtomicUsize = AtomicUsize::new(0);
type RelayServers = Vec<String>;
/// (address, max_capacity) for load-aware relay selection.
type RelayInfos = Vec<(String, i32)>;
/// Cached load: (host_with_port, connections)
type RelayLoads = Arc<Mutex<HashMap<String, i32>>>;
const CHECK_RELAY_TIMEOUT: u64 = 3_000;
static ALWAYS_USE_RELAY: AtomicBool = AtomicBool::new(false);
static MUST_LOGIN: AtomicBool = AtomicBool::new(false);

/// 在线 peer 数（最近 REG_TIMEOUT 内有注册/心跳）。
///
/// 由 io_loop 每 3s 从 PeerMap 刷新一次；集群 agent 心跳通过 [`online_peers`]
/// 注册的 getter 实时读取。原实现里 `node_agent::ONLINE_PEERS` 从未被写入，
/// hbbs 上报的 peers 恒为 0。
static ONLINE_PEERS: AtomicUsize = AtomicUsize::new(0);

/// 供 `node_agent::set_peers_getter` 注册的取值函数（必须是无捕获的 fn）。
pub fn online_peers() -> usize {
    ONLINE_PEERS.load(Ordering::Relaxed)
}

#[derive(Clone)]
struct Inner {
    serial: i32,
    /// 老端口基址（None = 只监听新端口）。中继过滤规则依赖它。
    legacy_port: Option<i32>,
    version: String,
    software_url: String,
    mask: Vec<Ipv4Network>,
    local_ip: String,
    sk: Option<sign::SecretKey>,
    secure_tcp_pk_b: PublicKey,
    secure_tcp_sk_b: SecretKey,
}

#[derive(Clone)]
pub struct RendezvousServer {
    tcp_punch: Arc<Mutex<HashMap<SocketAddr, Sink>>>,
    pm: PeerMap,
    tx: Sender,
    relay_servers: Arc<RelayServers>,
    relay_servers0: Arc<RelayServers>,
    relay_infos: RelayInfos,
    relay_loads: RelayLoads,
    rendezvous_servers: Arc<Vec<String>>,
    inner: Arc<Inner>,
    ws_map: Arc<Mutex<HashMap<SocketAddr, Sink>>>,
    /// peer 的 UDP 注册地址 → (注册时用的服务端 socket 身份, 最后登记时间)。
    /// 0 = 主端口 socket，1 = 老端口 socket。跨端口协调消息（PunchHole /
    /// RequestRelay 转发）必须用对端注册时的那个 socket 发回去，否则对称 NAT
    /// 会把它当成另一个目的地而丢弃。
    peer_sock: Arc<Mutex<HashMap<SocketAddr, (u8, Instant)>>>,
}

enum LoopFailure {
    UdpSocket,
    Listener3,
    Listener2,
    Listener,
    /// 老端口那一套监听/socket 出错，需要整组重建。
    Legacy,
}

/// 永不就绪的 future：`select!` 里用于让「未启用的可选分支」保持类型一致。
///
/// 老端口可以不开（默认），此时分支要 `pending()` 而不是 `continue`，否则
/// 会变成忙等；返回值类型由另一个分支推断，所以写成泛型避免手写类型名。
async fn never_ready<T>() -> T {
    std::future::pending().await
}

impl RendezvousServer {
    #[tokio::main(flavor = "multi_thread")]
    pub async fn start(
        port: i32,
        serial: i32,
        key: &str,
        rmem: usize,
        legacy_port: Option<i32>,
    ) -> ResultType<()> {
        let (key, sk) = Self::get_server_sk(key);
        let nat_port = port - 1;
        let ws_port = port + 2;
        let pm = PeerMap::new().await?;
        log::info!("serial={}", serial);
        let rendezvous_servers = get_servers(&get_arg("rendezvous-servers"), "rendezvous-servers");
        log::info!("Listening on tcp/udp :{}", port);
        log::info!("Listening on tcp :{}, extra port for NAT test", nat_port);
        log::info!("Listening on websocket :{}", ws_port);
        let mut socket = create_udp_listener(port, rmem).await?;
        // 反向兼容端口：个别网络的防火墙只放行 21115-21119，需要再监听一套老端口。
        // 两套端口共用同一个 self.pm / relay_servers，跨端口注册的两端仍能互相打洞。
        let mut legacy_socket = None;
        let mut legacy_listener = None;
        let mut legacy_listener2 = None;
        let mut legacy_listener3 = None;
        if let Some(lp) = legacy_port {
            log::info!("Listening legacy ports on tcp/udp :{}", lp);
            log::info!(
                "Listening legacy tcp :{}, extra port for NAT test",
                lp - 1
            );
            log::info!("Listening legacy websocket :{}", lp + 2);
            legacy_socket = Some(create_udp_listener(lp, rmem).await?);
            legacy_listener = Some(create_tcp_listener(lp).await?);
            legacy_listener2 = Some(create_tcp_listener(lp - 1).await?);
            legacy_listener3 = Some(create_tcp_listener(lp + 2).await?);
        }
        let (tx, mut rx) = mpsc::unbounded_channel::<Data>();
        // 把发送端交给集群 agent，用于热更新中继列表
        set_relay_update_tx(tx.clone());
        let software_url = get_arg("software-url");
        let version = hbb_common::get_version_from_url(&software_url);
        if !version.is_empty() {
            log::info!("software_url: {}, version: {}", software_url, version);
        }
        let mask: Vec<Ipv4Network> = get_arg("mask")
            .split(',')
            .filter_map(|s| s.trim().parse().ok())
            .collect();
        let local_ip = if mask.is_empty() {
            "".to_owned()
        } else {
            get_arg_or(
                "local-ip",
                local_ip_address::local_ip()
                    .map(|x| x.to_string())
                    .unwrap_or_default(),
            )
        };
        // For privacy use per connection key pair
        let (secure_tcp_pk_b, secure_tcp_sk_b) = box_::gen_keypair();
        let mut rs = Self {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            pm,
            tx: tx.clone(),
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            relay_infos: Default::default(),
            relay_loads: Default::default(),
            rendezvous_servers: Arc::new(rendezvous_servers),
            inner: Arc::new(Inner {
                serial,
                legacy_port,
                version,
                software_url,
                sk,
                mask,
                local_ip,
                secure_tcp_pk_b,
                secure_tcp_sk_b,
            }),
            ws_map: Arc::new(Mutex::new(HashMap::new())),
            peer_sock: Arc::new(Mutex::new(HashMap::new())),
        };
        log::info!("masks ({}): {:?}", rs.inner.mask.len(), rs.inner.mask);
        log::info!("local-ip: {:?}", rs.inner.local_ip);
        std::env::set_var("PORT_FOR_API", port.to_string());
        rs.parse_relay_servers(&get_arg("relay-servers"));
        let mut listener = create_tcp_listener(port).await?;
        let mut listener2 = create_tcp_listener(nat_port).await?;
        let mut listener3 = create_tcp_listener(ws_port).await?;
        let test_addr = std::env::var("TEST_HBBS").unwrap_or_default();
        if std::env::var("ALWAYS_USE_RELAY")
            .unwrap_or_default()
            .to_uppercase()
            == "Y"
        {
            ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
        }
        log::info!(
            "ALWAYS_USE_RELAY={}",
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );

        let must_login = get_arg("must-login");
        log::debug!("must_login={}", must_login);
        if must_login.to_uppercase() == "Y"
            || (must_login == ""
                && std::env::var("MUST_LOGIN")
                    .unwrap_or_default()
                    .to_uppercase()
                    == "Y")
        {
            MUST_LOGIN.store(true, Ordering::SeqCst);
        }

        log::info!(
            "MUST_LOGIN={}",
            if MUST_LOGIN.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );
        if test_addr.to_lowercase() != "no" {
            let test_addr = if test_addr.is_empty() {
                listener.local_addr()?
            } else {
                test_addr.parse()?
            };
            tokio::spawn(async move {
                if let Err(err) = test_hbbs(test_addr).await {
                    if test_addr.is_ipv6() && test_addr.ip().is_unspecified() {
                        let mut test_addr = test_addr;
                        test_addr.set_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                        if let Err(err) = test_hbbs(test_addr).await {
                            log::error!("Failed to run hbbs test with {test_addr}: {err}");
                            std::process::exit(1);
                        }
                    } else {
                        log::error!("Failed to run hbbs test with {test_addr}: {err}");
                        std::process::exit(1);
                    }
                }
            });
        };
        let main_task = async move {
            loop {
                log::info!("Start");
                match rs
                    .io_loop(
                        &mut rx,
                        &mut listener,
                        &mut listener2,
                        &mut listener3,
                        &mut socket,
                        &mut legacy_socket,
                        &mut legacy_listener,
                        &mut legacy_listener2,
                        &mut legacy_listener3,
                        &key,
                    )
                    .await
                {
                    LoopFailure::UdpSocket => {
                        drop(socket);
                        socket = create_udp_listener(port, rmem).await?;
                    }
                    LoopFailure::Listener => {
                        drop(listener);
                        listener = create_tcp_listener(port).await?;
                    }
                    LoopFailure::Listener2 => {
                        drop(listener2);
                        listener2 = create_tcp_listener(nat_port).await?;
                    }
                    LoopFailure::Listener3 => {
                        drop(listener3);
                        listener3 = create_tcp_listener(ws_port).await?;
                    }
                    LoopFailure::Legacy => {
                        if let Some(lp) = legacy_port {
                            log::warn!("legacy listeners failed, recreating on :{}", lp);
                            drop(legacy_socket);
                            drop(legacy_listener);
                            drop(legacy_listener2);
                            drop(legacy_listener3);
                            legacy_socket = Some(create_udp_listener(lp, rmem).await?);
                            legacy_listener = Some(create_tcp_listener(lp).await?);
                            legacy_listener2 = Some(create_tcp_listener(lp - 1).await?);
                            legacy_listener3 = Some(create_tcp_listener(lp + 2).await?);
                        }
                    }
                }
            }
        };
        let listen_signal = listen_signal();
        tokio::select!(
            res = main_task => res,
            res = listen_signal => res,
        )
    }


    async fn io_loop(
        &mut self,
        rx: &mut Receiver,
        listener: &mut TcpListener,
        listener2: &mut TcpListener,
        listener3: &mut TcpListener,
        socket: &mut FramedSocket,
        legacy_socket: &mut Option<FramedSocket>,
        legacy_listener: &mut Option<TcpListener>,
        legacy_listener2: &mut Option<TcpListener>,
        legacy_listener3: &mut Option<TcpListener>,
        key: &str,
    ) -> LoopFailure {
        /// 事件：select 只负责「选出发生了什么」，处理放在 select 之后。
        ///
        /// 不能在 `select!` 的分支体里直接调用 handler：分支体执行时，其余 future
        /// 仍然存活并持有各自 listener/socket 的 `&mut`，和 handler 需要的借用冲突
        /// （同一个 socket 既在 future 里 `.next()`，又要在 handler 里 `send()`）。
        /// 改成「分支只产出事件、语句结束后统一分发」，借用随 select 语句析构释放。
        enum Ev {
            Timer,
            Data(Data),
            Udp(BytesMut, SocketAddr),
            LegacyUdp(BytesMut, SocketAddr),
            Tcp(TcpStream, SocketAddr),
            Tcp2(TcpStream, SocketAddr),
            Tcp3(TcpStream, SocketAddr),
            LegacyTcp(TcpStream, SocketAddr),
            LegacyTcp2(TcpStream, SocketAddr),
            LegacyTcp3(TcpStream, SocketAddr),
        }
        let mut timer_check_relay = interval(Duration::from_millis(CHECK_RELAY_TIMEOUT));
        loop {
            let ev = tokio::select! {
                _ = timer_check_relay.tick() => Ev::Timer,
                Some(data) = rx.recv() => Ev::Data(data),
                res = socket.next() => match res {
                    Some(Ok((bytes, addr))) => Ev::Udp(bytes, addr.into()),
                    Some(Err(err)) => {
                        log::error!("udp failure: {}", err);
                        return LoopFailure::UdpSocket;
                    }
                    None => continue,
                },
                // 老端口未开启时 `pending()` 让这个分支永远不触发。
                res = async {
                    match legacy_socket.as_mut() {
                        Some(s) => s.next().await,
                        None => never_ready().await,
                    }
                } => match res {
                    Some(Ok((bytes, addr))) => Ev::LegacyUdp(bytes, addr.into()),
                    Some(Err(err)) => {
                        log::error!("legacy udp failure: {}", err);
                        return LoopFailure::Legacy;
                    }
                    None => continue,
                },
                res = listener2.accept() => match res {
                    Ok((stream, addr)) => Ev::Tcp2(stream, addr),
                    Err(err) => {
                        log::error!("listener2.accept failed: {}", err);
                        return LoopFailure::Listener2;
                    }
                },
                res = listener3.accept() => match res {
                    Ok((stream, addr)) => Ev::Tcp3(stream, addr),
                    Err(err) => {
                        log::error!("listener3.accept failed: {}", err);
                        return LoopFailure::Listener3;
                    }
                },
                res = listener.accept() => match res {
                    Ok((stream, addr)) => Ev::Tcp(stream, addr),
                    Err(err) => {
                        log::error!("listener.accept failed: {}", err);
                        return LoopFailure::Listener;
                    }
                },
                res = async {
                    match legacy_listener.as_mut() {
                        Some(l) => l.accept().await,
                        None => never_ready().await,
                    }
                } => match res {
                    Ok((stream, addr)) => Ev::LegacyTcp(stream, addr),
                    Err(err) => {
                        log::error!("legacy listener.accept failed: {}", err);
                        return LoopFailure::Legacy;
                    }
                },
                res = async {
                    match legacy_listener2.as_mut() {
                        Some(l) => l.accept().await,
                        None => never_ready().await,
                    }
                } => match res {
                    Ok((stream, addr)) => Ev::LegacyTcp2(stream, addr),
                    Err(err) => {
                        log::error!("legacy listener2.accept failed: {}", err);
                        return LoopFailure::Legacy;
                    }
                },
                res = async {
                    match legacy_listener3.as_mut() {
                        Some(l) => l.accept().await,
                        None => never_ready().await,
                    }
                } => match res {
                    Ok((stream, addr)) => Ev::LegacyTcp3(stream, addr),
                    Err(err) => {
                        log::error!("legacy listener3.accept failed: {}", err);
                        return LoopFailure::Legacy;
                    }
                },
            };
            match ev {
                Ev::Timer => {
                    // 刷新在线 peer 数（供 node_agent 心跳上报）。成本 = 一把 map 读锁 + 若干 try_read。
                    ONLINE_PEERS.store(self.pm.online_count(REG_TIMEOUT).await, Ordering::Relaxed);
                    {
                        let now = Instant::now();
                        self.peer_sock
                            .lock()
                            .await
                            .retain(|_, (_, t)| now.duration_since(*t).as_secs() < 900);
                    }
                    if self.relay_servers0.len() > 1 {
                        let rs = self.relay_servers0.clone();
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            check_relay_servers(rs, tx).await;
                        });
                    }
                }
                Ev::Data(data) => {
                    match data {
                        Data::Msg(msg, addr) => {
                            // 按对端注册时用的 socket 回发：客户端若从老端口注册，
                            // 它的 NAT 映射只对着老端口，从主端口发出去会被丢掉。
                            let sock_id = self
                                .peer_sock
                                .lock()
                                .await
                                .get(&try_into_v4(addr))
                                .map(|v| v.0)
                                .unwrap_or(0);
                            log::debug!(
                                "Data::Msg -> {} via {} socket",
                                addr,
                                if sock_id == 1 { "legacy" } else { "primary" }
                            );
                            if sock_id == 1 && legacy_socket.is_some() {
                                if let Some(s) = legacy_socket.as_mut() {
                                    allow_err!(s.send(msg.as_ref(), addr).await);
                                }
                            } else {
                                allow_err!(socket.send(msg.as_ref(), addr).await);
                            }
                        }
                        Data::RelayServers0(rs) => { self.parse_relay_servers(&rs); }
                        Data::RelayServers(rs) => { self.relay_servers = Arc::new(rs); }
                        Data::RelayRemove(addrs) => { self.remove_relay_servers(&addrs); }
                        Data::RelayLoads(loads) => { *self.relay_loads.lock().await = loads; }
                    }
                }
                Ev::Udp(bytes, addr) => {
                    if let Err(err) = self.handle_udp(&bytes, addr, socket, 0, key).await {
                        log::error!("udp failure: {}", err);
                        return LoopFailure::UdpSocket;
                    }
                }
                Ev::LegacyUdp(bytes, addr) => {
                    if let Some(s) = legacy_socket.as_mut() {
                        if let Err(err) = self.handle_udp(&bytes, addr, s, 1, key).await {
                            log::error!("legacy udp failure: {}", err);
                            return LoopFailure::Legacy;
                        }
                    }
                }
                Ev::Tcp2(stream, addr) => {
                    stream.set_nodelay(true).ok();
                    self.handle_listener2(stream, addr).await;
                }
                Ev::Tcp3(stream, addr) => {
                    stream.set_nodelay(true).ok();
                    self.handle_listener(stream, addr, key, true).await;
                }
                Ev::Tcp(stream, addr) => {
                    stream.set_nodelay(true).ok();
                    self.handle_listener(stream, addr, key, false).await;
                }
                Ev::LegacyTcp(stream, addr) => {
                    stream.set_nodelay(true).ok();
                    self.handle_listener(stream, addr, key, false).await;
                }
                Ev::LegacyTcp2(stream, addr) => {
                    stream.set_nodelay(true).ok();
                    self.handle_listener2(stream, addr).await;
                }
                Ev::LegacyTcp3(stream, addr) => {
                    stream.set_nodelay(true).ok();
                    self.handle_listener(stream, addr, key, true).await;
                }
            }
        }
    }

    #[inline]
    async fn handle_udp(
        &mut self,
        bytes: &BytesMut,
        addr: SocketAddr,
        socket: &mut FramedSocket,
        sock_id: u8,
        key: &str,
    ) -> ResultType<()> {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // B registered
                    if !rp.id.is_empty() {
                        log::trace!("New peer registered: {:?} {:?}", &rp.id, &addr);
                        let request_pk = self.update_addr(rp.id, addr).await;
                        self.peer_sock
                            .lock()
                            .await
                            .insert(try_into_v4(addr), (sock_id, Instant::now()));
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_register_peer_response(RegisterPeerResponse {
                            request_pk,
                            ..Default::default()
                        });
                        socket.send(&msg_out, addr).await?;
                        if self.inner.serial > rp.serial {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_configure_update(ConfigUpdate {
                                serial: self.inner.serial,
                                rendezvous_servers: (*self.rendezvous_servers).clone(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                    }
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    let response = self.handle_register_pk(rk, addr, false).await;
                    match response {
                        Err(err) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: err.into(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                        Ok(res) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: res.into(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                    }
                }
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    // UDP PunchHoleRequest is intentionally unsupported.
                    // The supported client path sends PunchHoleRequest over TCP/WS.
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    self.handle_hole_sent(phs, addr, Some(socket)).await?;
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    self.handle_local_addr(la, addr, Some(socket)).await?;
                }
                Some(rendezvous_message::Union::ConfigureUpdate(mut cu)) => {
                    if try_into_v4(addr).ip().is_loopback() && cu.serial > self.inner.serial {
                        let mut inner: Inner = (*self.inner).clone();
                        inner.serial = cu.serial;
                        self.inner = Arc::new(inner);
                        self.rendezvous_servers = Arc::new(
                            cu.rendezvous_servers
                                .drain(..)
                                .filter(|x| {
                                    !x.is_empty()
                                        && test_if_valid_server(x, "rendezvous-server").is_ok()
                                })
                                .collect(),
                        );
                        log::info!(
                            "configure updated: serial={} rendezvous-servers={:?}",
                            self.inner.serial,
                            self.rendezvous_servers
                        );
                    }
                }
                Some(rendezvous_message::Union::SoftwareUpdate(su)) => {
                    if !self.inner.version.is_empty() && su.url != self.inner.version {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_software_update(SoftwareUpdate {
                            url: self.inner.software_url.clone(),
                            ..Default::default()
                        });
                        socket.send(&msg_out, addr).await?;
                    }
                }
                Some(rendezvous_message::Union::TestNatRequest(tar)) => {
                    // CRITICAL: respond to TestNatRequest over UDP so the client
                    // can learn its NAT external port for the punch socket.
                    // Without this, the client's test_udp_uat always reports
                    // port=0, causing it to fall back to TCP punch and breaking
                    // Phase 3 relay upgrade (Phase 3 STUN reports a different
                    // port than the actual punch socket, so the peer's packets
                    // never reach us).
                    let mut res = TestNatResponse {
                        port: addr.port() as _,
                        ip: addr.ip().to_canonical().to_string().into_bytes().into(),
                        ..Default::default()
                    };
                    if self.inner.serial > tar.serial {
                        let mut cu = ConfigUpdate::new();
                        cu.serial = self.inner.serial;
                        cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                        res.cu = MessageField::from_option(Some(cu));
                    }
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_test_nat_response(res);
                    socket.send(&msg_out, addr).await?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[inline]
    async fn handle_tcp(
        &mut self,
        bytes: &[u8],
        sink: &mut Option<Sink>,
        addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> bool {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            // log::debug!("Received TCP message from {}: {:?}", addr, msg_in);
            match msg_in.union {
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // B registered
                    if !rp.id.is_empty() {
                        log::trace!("New peer registered: {:?} {:?}", &rp.id, &addr);
                        let request_pk = self.update_addr(rp.id, addr).await;
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_register_peer_response(RegisterPeerResponse {
                            request_pk,
                            ..Default::default()
                        });
                        Self::send_to_sink(sink, msg_out).await;
                        if self.inner.serial > rp.serial {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_configure_update(ConfigUpdate {
                                serial: self.inner.serial,
                                rendezvous_servers: (*self.rendezvous_servers).clone(),
                                ..Default::default()
                            });
                            Self::send_to_sink(sink, msg_out).await;
                        }
                    }
                }
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    // there maybe several attempt, so sink can be none
                    if let Some(sink) = sink.take() {
                        self.tcp_punch.lock().await.insert(try_into_v4(addr), sink);
                    }
                    allow_err!(self.handle_tcp_punch_hole_request(addr, ph, key, ws).await);
                    return true;
                }
                Some(rendezvous_message::Union::RequestRelay(mut rf)) => {
                    // there maybe several attempt, so sink can be none
                    if let Some(sink) = sink.take() {
                        self.tcp_punch.lock().await.insert(try_into_v4(addr), sink);
                    }
                    if let Some(peer) = self.pm.get_in_memory(&rf.id).await {
                        let mut msg_out = RendezvousMessage::new();
                        rf.socket_addr = AddrMangle::encode(addr).into();
                        msg_out.set_request_relay(rf);
                        let peer_addr = peer.read().await.socket_addr;
                        self.tx.send(Data::Msg(msg_out.into(), peer_addr)).ok();
                    }
                    return true;
                }
                Some(rendezvous_message::Union::RelayResponse(mut rr)) => {
                    let addr_b = AddrMangle::decode(&rr.socket_addr);
                    rr.socket_addr = Default::default();
                    let id = rr.id();
                    if !id.is_empty() {
                        let pk = self.get_pk(&rr.version, id.to_owned()).await;
                        rr.set_pk(pk);
                    }
                    let mut msg_out = RendezvousMessage::new();
                    if !rr.relay_server.is_empty() {
                        if self.is_lan(addr_b) {
                            // https://github.com/rustdesk/rustdesk-server/issues/24
                            rr.relay_server = self.inner.local_ip.clone();
                        } else if rr.relay_server == self.inner.local_ip {
                            rr.relay_server = self.get_relay_server(addr.ip(), addr_b.ip()).await;
                        }
                    }
                    msg_out.set_relay_response(rr);
                    allow_err!(self.send_to_tcp_sync(msg_out, addr_b).await);
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    allow_err!(self.handle_hole_sent(phs, addr, None).await);
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    allow_err!(self.handle_local_addr(la, addr, None).await);
                }
                Some(rendezvous_message::Union::TestNatRequest(tar)) => {
                    let mut msg_out = RendezvousMessage::new();
                    let mut res = TestNatResponse {
                        port: addr.port() as _,
                        ip: addr.ip().to_canonical().to_string().into_bytes().into(),
                        ..Default::default()
                    };
                    if self.inner.serial > tar.serial {
                        let mut cu = ConfigUpdate::new();
                        cu.serial = self.inner.serial;
                        cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                        res.cu = MessageField::from_option(Some(cu));
                    }
                    msg_out.set_test_nat_response(res);
                    Self::send_to_sink(sink, msg_out).await;
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    let response = self.handle_register_pk(rk, addr, ws).await;
                    match response {
                        Err(err) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: err.into(),
                                ..Default::default()
                            });
                            Self::send_to_sink(sink, msg_out).await;
                            return false;
                        }
                        Ok(res) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: res.into(),
                                ..Default::default()
                            });
                            Self::send_to_sink(sink, msg_out).await;
                            if ws {
                                // for ws, we can only get addr when register_pk
                                if let Some(sink) = sink.take() {
                                    self.ws_map.lock().await.insert(try_into_v4(addr), sink);
                                }
                            }
                            return true;
                        }
                    }
                }
                Some(rendezvous_message::Union::KeyExchange(ex)) => {
                    log::trace!("KeyExchange {:?} <- bytes: {:?}", addr, hex::encode(&bytes));
                    if ex.keys.len() != 2 {
                        log::error!("Handshake failed: invalid phase 2 key exchange message");
                        return false;
                    }
                    log::trace!("KeyExchange their_pk: {:?}", hex::encode(&ex.keys[0]));
                    log::trace!("KeyExchange box: {:?}", hex::encode(&ex.keys[1]));
                    let their_pk: [u8; 32] = ex.keys[0].to_vec().try_into().unwrap();
                    let cryptobox: [u8; 48] = ex.keys[1].to_vec().try_into().unwrap();
                    let symetric_key = get_symetric_key_from_msg(
                        self.inner.secure_tcp_sk_b.0,
                        their_pk,
                        &cryptobox,
                    );
                    log::debug!("KeyExchange symetric key: {:?}", hex::encode(&symetric_key));
                    let key = secretbox::Key::from_slice(&symetric_key);
                    match key {
                        Some(key) => {
                            if let Some(sink) = sink.as_mut() {
                                match sink {
                                    Sink::Wss(s) => s.encrypt = Some(Encrypt::new(key)),
                                    Sink::Tss(s) => s.encrypt = Some(Encrypt::new(key)),
                                }
                            }
                            log::debug!("KeyExchange symetric key set");
                            return true;
                        }
                        None => {
                            log::error!("KeyExchange symetric key NOT set");
                            return false;
                        }
                    }
                }
                Some(rendezvous_message::Union::OnlineRequest(or)) => {
                    let mut states = self.peers_online_state(or.peers).await;
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_online_response(OnlineResponse {
                        states: states.into(),
                        ..Default::default()
                    });
                    Self::send_to_sink(sink, msg_out).await;
                }
                _ => {}
            }
        }
        false
    }

    async fn peers_online_state(&mut self, peers: Vec<String>) -> BytesMut {
        let mut states = BytesMut::zeroed((peers.len() + 7) / 8);
        for (i, peer_id) in peers.iter().enumerate() {
            if let Some(peer) = self.pm.get_in_memory(peer_id).await {
                let elapsed = peer.read().await.last_reg_time.elapsed().as_millis() as i64;
                // bytes index from left to right
                let states_idx = i / 8;
                let bit_idx = 7 - i % 8;
                if elapsed < REG_TIMEOUT {
                    states[states_idx] |= 0x01 << bit_idx;
                }
            }
        }
        states
    }

    async fn handle_register_pk(
        &mut self,
        rk: RegisterPk,
        addr: SocketAddr,
        ws: bool,
    ) -> Result<register_pk_response::Result, register_pk_response::Result> {
        if rk.uuid.is_empty() || rk.pk.is_empty() {
            return Err(INVALID_ID_FORMAT);
        }
        let id = rk.id;
        let ip = addr.ip().to_string();
        if id.len() < 6 {
            return Err(UUID_MISMATCH);
            //return Err(send_rk_res(socket, addr, UUID_MISMATCH).await);
        } else if !self.check_ip_blocker(&ip, &id).await {
            return Err(TOO_FREQUENT);
            //return Err(send_rk_res(socket, addr, TOO_FREQUENT).await);
        }
        let peer = self.pm.get_or(&id).await;
        let (changed, ip_changed) = {
            let peer = peer.read().await;
            if peer.uuid.is_empty() {
                (true, false)
            } else {
                if peer.uuid == rk.uuid {
                    if peer.info.ip != ip && peer.pk != rk.pk {
                        log::warn!(
                            "Peer {} ip/pk mismatch: {}/{:?} vs {}/{:?}",
                            id,
                            ip,
                            rk.pk,
                            peer.info.ip,
                            peer.pk,
                        );
                        drop(peer);
                        return Err(UUID_MISMATCH);
                        //return Err(send_rk_res(socket, addr, UUID_MISMATCH).await);
                    }
                } else {
                    log::warn!(
                        "Peer {} uuid mismatch: {:?} vs {:?}",
                        id,
                        rk.uuid,
                        peer.uuid
                    );
                    drop(peer);
                    return Err(UUID_MISMATCH);
                    //return Err(send_rk_res(socket, addr, UUID_MISMATCH).await);
                }
                let ip_changed = peer.info.ip != ip;
                (
                    peer.uuid != rk.uuid || peer.pk != rk.pk || ip_changed,
                    ip_changed,
                )
            }
        };
        let mut req_pk = peer.read().await.reg_pk;
        if req_pk.1.elapsed().as_secs() > 6 {
            req_pk.0 = 0;
        } else if req_pk.0 > 2 {
            return Err(TOO_FREQUENT);
            //return Err(send_rk_res(socket, addr, TOO_FREQUENT).await);
        }
        req_pk.0 += 1;
        req_pk.1 = Instant::now();
        peer.write().await.reg_pk = req_pk;
        if ip_changed {
            let mut lock = IP_CHANGES.lock().await;
            if let Some((tm, ips)) = lock.get_mut(&id) {
                if tm.elapsed().as_secs() > IP_CHANGE_DUR {
                    *tm = Instant::now();
                    ips.clear();
                    ips.insert(ip.clone(), 1);
                } else if let Some(v) = ips.get_mut(&ip) {
                    *v += 1;
                } else {
                    ips.insert(ip.clone(), 1);
                }
            } else {
                lock.insert(
                    id.clone(),
                    (Instant::now(), HashMap::from([(ip.clone(), 1)])),
                );
            }
        }
        if changed || ws {
            // update peer info，解决tcp过程中不更新在线时间的问题
            self.pm.update_pk(id, peer, addr, rk.uuid, rk.pk, ip).await;
        }
        Ok(register_pk_response::Result::OK)
        // let mut msg_out = RendezvousMessage::new();
        // msg_out.set_register_pk_response(RegisterPkResponse {
        //     result: register_pk_response::Result::OK.into(),
        //     ..Default::default()
        // });
        // Ok(msg_out)
    }

    #[inline]
    async fn update_addr(&mut self, id: String, socket_addr: SocketAddr) -> bool {
        let (request_pk, ip_change) = if let Some(old) = self.pm.get_in_memory(&id).await {
            let mut old = old.write().await;
            let ip = socket_addr.ip();
            let ip_change = if old.socket_addr.port() != 0 {
                ip != old.socket_addr.ip()
            } else {
                ip.to_string() != old.info.ip
            } && !ip.is_loopback();
            let request_pk = old.pk.is_empty() || ip_change;
            if !request_pk {
                old.socket_addr = socket_addr;
                old.last_reg_time = Instant::now();
            }
            let ip_change = if ip_change && old.reg_pk.0 <= 2 {
                Some(if old.socket_addr.port() == 0 {
                    old.info.ip.clone()
                } else {
                    old.socket_addr.to_string()
                })
            } else {
                None
            };
            (request_pk, ip_change)
        } else {
            (true, None)
        };
        if let Some(old) = ip_change {
            log::info!("IP change of {} from {} to {}", id, old, socket_addr);
        }
        request_pk
        // let mut msg_out = RendezvousMessage::new();
        // msg_out.set_register_peer_response(RegisterPeerResponse {
        //     request_pk,
        //     ..Default::default()
        // });
        // socket.send(&msg_out, socket_addr).await
    }

    #[inline]
    async fn handle_hole_sent<'a>(
        &mut self,
        phs: PunchHoleSent,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
    ) -> ResultType<()> {
        // punch hole sent from B, tell A that B is ready to be connected
        let addr_a = AddrMangle::decode(&phs.socket_addr);
        log::debug!(
            "{} punch hole response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: AddrMangle::encode(addr).into(),
            pk: self.get_pk(&phs.version, phs.id).await,
            relay_server: phs.relay_server.clone(),
            relay_servers: phs.relay_servers.into(),
            relay_rtts: phs.relay_rtts.into(),
            is_udp: socket.is_some(),
            ..Default::default()
        };
        if let Ok(t) = phs.nat_type.enum_value() {
            p.set_nat_type(t);
        }
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_local_addr<'a>(
        &mut self,
        la: LocalAddr,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
    ) -> ResultType<()> {
        // relay local addrs of B to A
        let addr_a = AddrMangle::decode(&la.socket_addr);
        log::debug!(
            "{} local addrs response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: la.local_addr.first().cloned().unwrap_or_default(),
            socket_addrs: la.local_addr.clone(),
            pk: self.get_pk(&la.version, la.id).await,
            relay_server: la.relay_server,
            ..Default::default()
        };
        p.set_is_local(true);
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<(RendezvousMessage, Option<SocketAddr>)> {
        let mut ph = ph;
        if !key.is_empty() && ph.licence_key != key {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::LICENSE_MISMATCH.into(),
                ..Default::default()
            });
            return Ok((msg_out, None));
        }
        // if secret is not empty check token by jwt
        if MUST_LOGIN.load(Ordering::SeqCst) {
            if ph.token.is_empty() {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    other_failure: String::from("Connection failed, please login!"),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            } else if !jwt::SECRET.is_empty() {
                let token = ph.token;
                let token = jwt::verify_token(token.as_str());
                if token.is_err() {
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_punch_hole_response(PunchHoleResponse {
                        //提示重新登录
                        other_failure: String::from("Token error, please log out and log back in!"),
                        ..Default::default()
                    });
                    return Ok((msg_out, None));
                }
            }
        }
        let id = ph.id;
        // punch hole request from A, relay to B,
        // check if in same intranet first,
        // fetch local addrs if in same intranet.
        // because punch hole won't work if in the same intranet,
        // all routers will drop such self-connections.
        if let Some(peer) = self.pm.get(&id).await {
            let (elapsed, peer_addr) = {
                let r = peer.read().await;
                (r.last_reg_time.elapsed().as_millis() as i64, r.socket_addr)
            };
            log::info!("PunchHoleRequest for id={} forwarding to peer_addr={} (elapsed={}ms)", id, peer_addr, elapsed);
            if elapsed >= REG_TIMEOUT {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    failure: punch_hole_response::Failure::OFFLINE.into(),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }
            let mut msg_out = RendezvousMessage::new();
            // Use reported local addresses for LAN detection (VPN/multi-segment).
            // The client enumerates all its non-loopback IPv4 addresses and sends
            // them via ph.local_addrs.  We check each one — if any matches a
            // configured mask, the client is considered "on LAN".
            // This handles VPN scenarios where the connection IP is a public IP
            // but the client's local IP (e.g. 10.x.x.x) belongs to a private subnet.
            let (is_lan, is_lan_via_local) = if !ph.local_addrs.is_empty() {
                let lan = ph.local_addrs.iter().any(|addr_bytes| {
                    let addr = AddrMangle::decode(addr_bytes);
                    addr.port() > 0 && self.is_lan(addr)
                });
                (lan, lan)
            } else {
                (self.is_lan(addr), false)
            };
            let peer_is_lan = self.is_lan(peer_addr);
            let mut relay_server = self.get_relay_server(addr.ip(), peer_addr.ip()).await;
            // If A reported local_addrs and is_lan became true via those, we
            // cannot trust peer_is_lan (which only checks B's connection IP).
            // B might be in the same VPN but behind a different public IP.
            // Only force relay when both is_lan values are based on connection IPs.
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                || (!is_lan_via_local && (peer_is_lan ^ is_lan))
            {
                if peer_is_lan {
                    // https://github.com/rustdesk/rustdesk-server/issues/24
                    relay_server = self.inner.local_ip.clone()
                }
                ph.nat_type = NatType::SYMMETRIC.into(); // will force relay
            }
            let same_intranet: bool = !ws
                && (peer_is_lan && is_lan || is_lan_via_local || {
                    match (peer_addr, addr) {
                        (SocketAddr::V4(a), SocketAddr::V4(b)) => a.ip() == b.ip(),
                        (SocketAddr::V6(a), SocketAddr::V6(b)) => a.ip() == b.ip(),
                        _ => false,
                    }
                });
            let socket_addr = AddrMangle::encode(addr).into();
            if same_intranet {
                log::debug!(
                    "Fetch local addr {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_fetch_local_addr(FetchLocalAddr {
                    socket_addr,
                    relay_server,
                    relay_servers: self.relay_servers.iter().map(|s| s.clone()).collect(),
                    ..Default::default()
                });
            } else {
                log::debug!(
                    "Punch hole {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_punch_hole(PunchHole {
                    socket_addr,
                    nat_type: ph.nat_type,
                    relay_server,
                    udp_port: ph.udp_port,
                    force_relay: ph.force_relay,
                    upnp_port: ph.upnp_port,
                    custom_tag: ph.custom_tag.clone(),
                    relay_servers: self.relay_servers.iter().map(|s| s.clone()).collect(),
                    ..Default::default()
                });
            }
            //
            Ok((msg_out, Some(peer_addr)))
        } else {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::ID_NOT_EXIST.into(),
                ..Default::default()
            });
            Ok((msg_out, None))
        }
    }

    #[inline]
    async fn handle_online_request(
        &mut self,
        stream: &mut FramedStream,
        peers: Vec<String>,
    ) -> ResultType<()> {
        let mut states = self.peers_online_state(peers).await;

        let mut msg_out = RendezvousMessage::new();
        msg_out.set_online_response(OnlineResponse {
            states: states.into(),
            ..Default::default()
        });
        stream.send(&msg_out).await?;

        Ok(())
    }

    #[inline]
    async fn send_to_tcp(&mut self, msg: RendezvousMessage, addr: SocketAddr) {
        let mut tcp = self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        tokio::spawn(async move {
            Self::send_to_sink(&mut tcp, msg).await;
        });
    }

    #[inline]
    async fn send_to_sink(sink: &mut Option<Sink>, msg: RendezvousMessage) {
        if let Some(sink) = sink.as_mut() {
            sink.send(&msg).await;
        }
    }

    #[inline]
    async fn send_to_tcp_sync(
        &mut self,
        msg: RendezvousMessage,
        addr: SocketAddr,
    ) -> ResultType<()> {
        let mut sink = self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        Self::send_to_sink(&mut sink, msg).await;
        Ok(())
    }

    #[inline]
    async fn handle_tcp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, ws).await?;
        if let Some(addr) = to_addr {
            let mut sink = self.ws_map.lock().await.remove(&try_into_v4(addr));
            if let Some(s) = sink.as_mut() {
                s.send(&msg).await;
            } else {
                self.tx.send(Data::Msg(msg.into(), addr))?;
            }
        } else {
            self.send_to_tcp_sync(msg, addr).await?;
        }
        Ok(())
    }

    #[inline]
    // UDP 的 PunchHoleRequest 已按上游 CVE-2026-30784 修复停用（防 UDP 反射放大）。
    // 保留实现以便将来若重新启用时有据可查，故允许未使用。
    #[allow(dead_code)]
    async fn handle_udp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
    ) -> ResultType<()> {
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, false).await?;
        self.tx.send(Data::Msg(
            msg.into(),
            match to_addr {
                Some(addr) => addr,
                None => addr,
            },
        ))?;
        Ok(())
    }

    async fn check_ip_blocker(&self, ip: &str, id: &str) -> bool {
        let mut lock = IP_BLOCKER.lock().await;
        let now = Instant::now();
        if let Some(old) = lock.get_mut(ip) {
            let counter = &mut old.0;
            if counter.1.elapsed().as_secs() > IP_BLOCK_DUR {
                counter.0 = 0;
            } else if counter.0 > 30 {
                return false;
            }
            counter.0 += 1;
            counter.1 = now;

            let counter = &mut old.1;
            let is_new = counter.0.get(id).is_none();
            if counter.1.elapsed().as_secs() > DAY_SECONDS {
                counter.0.clear();
            } else if counter.0.len() > 300 {
                return !is_new;
            }
            if is_new {
                counter.0.insert(id.to_owned());
            }
            counter.1 = now;
        } else {
            lock.insert(ip.to_owned(), ((0, now), (Default::default(), now)));
        }
        true
    }

    fn parse_relay_servers(&mut self, relay_servers: &str) {
        let mut rs = get_servers(relay_servers, "relay-servers");
        // 单栈模式下不把老端口（21115-21119）的中继下发给客户端，免得客户端被
        // 引导到没人监听的端口上；双栈模式（--legacy-port 已开）下老端口中继是
        // 可用的，必须原样下发，否则「防火墙只放行老端口」的网络连中继都没有。
        let legacy_enabled = self.inner.legacy_port.is_some();
        let legacy: Vec<String> = if legacy_enabled {
            Vec::new()
        } else {
            rs
            .iter()
                .filter(|s| relay_on_legacy_port(s))
                .cloned()
                .collect()
        };
        if !legacy.is_empty() {
            rs.retain(|s| !relay_on_legacy_port(s));
            if rs.is_empty() {
                // 全部中继都在老端口：保留原列表，至少不至于让客户端无中继可用。
                log::warn!("所有中继都在老端口 {:?}，保留它们避免无中继可用", legacy);
            } else {
                log::warn!("已忽略老端口中继 {:?}，请升级到 31115-31119", legacy);
            }
        }
        self.relay_servers0 = Arc::new(rs.clone());
        self.relay_servers = self.relay_servers0.clone();
        // Parse extended format "host:port:capacity"
        let mut infos = Vec::new();
        for s in rs.iter() {
            let parts: Vec<&str> = s.split(':').collect();
            if parts.len() >= 3 {
                let capacity = parts[2].parse::<i32>().unwrap_or(100);
                let addr = format!("{}:{}", parts[0], parts[1]);
                infos.push((addr, capacity));
            } else {
                infos.push((s.clone(), 100)); // default capacity 100
            }
        }
        self.relay_infos = infos;
    }

    /// 从当前中继列表里剔除指定地址（管理员手动下线）。
    ///
    /// 与 `parse_relay_servers` 的区别：这里**只减不增**，且两处状态一起剔除
    /// （`relay_servers0` 是健康检查基准，只改 `relay_servers` 会在下次
    /// check_relay_servers 后把它加回来）。全部被剔除时保留原列表并告警：
    /// 中继全清空会让客户端彻底没有中继可用，比"下线没生效"更糟。
    fn remove_relay_servers(&mut self, addrs: &[String]) {
        let keep = |list: &RelayServers| -> RelayServers {
            list.iter()
                .filter(|s| !addrs.iter().any(|a| a == *s))
                .cloned()
                .collect()
        };
        let new0 = keep(&self.relay_servers0);
        if new0.is_empty() {
            log::warn!(
                "调度下线的中继 {:?} 覆盖了全部中继，保留原列表避免无中继可用",
                addrs
            );
            return;
        }
        let new_servers = keep(&self.relay_servers);
        // relay_infos 同步剔除，否则被下线地址的 capacity 会残留
        self.relay_infos
            .retain(|(addr, _)| !addrs.iter().any(|a| a == addr));
        self.relay_servers0 = Arc::new(new0.clone());
        // relay_servers 可能被 check_relay_servers 换成只剩存活项的列表，
        // 剔除后为空说明原本就全部不存活，回落到新的基准列表。
        self.relay_servers = Arc::new(if new_servers.is_empty() {
            new0
        } else {
            new_servers
        });
        log::info!("已按调度剔除下线中继: {:?}", addrs);
    }

    async fn get_relay_server(&self, _pa: IpAddr, _pb: IpAddr) -> String {
        if self.relay_servers.is_empty() {
            return "".to_owned();
        } else if self.relay_servers.len() == 1 {
            return self.relay_servers[0].clone();
        }
        // 按调度顺序选路：relay_servers 的顺序就是 api-server 排好的优先级
        // （分数升序），取第一台未过载的即可。
        //
        // 早先这里用 ROTATION_RELAY_SERVER 做全局轮转，等于把调度顺序丢掉，
        // 于是"调人工权重 / 调度权重"在客户端实际连的中继上看不出任何变化。
        // 现在轮转只在"负载率并列"之间分摊，见下面的分支。
        //
        // 先把 (地址, 容量, 连接数) 快照出来再放锁：下面的循环要提前 return，
        // 持有 guard 的闭包会让 borrow checker 拒绝 drop。
        let snapshot: Vec<(String, i32, i32)> = {
            let loads = self.relay_loads.lock().await;
            self.relay_servers
                .iter()
                .map(|s| {
                    let default_entry = (s.clone(), 100);
                    let (host, capacity) = self
                        .relay_infos
                        .iter()
                        .find(|(addr, _)| s.starts_with(addr.as_str()) || addr.starts_with(s))
                        .unwrap_or(&default_entry);
                    let conns = loads.get(host).copied().unwrap_or(0);
                    (s.clone(), *capacity, conns)
                })
                .collect()
        };

        // 1) 按调度顺序，第一台未过载（<80%）的中继直接胜出
        for (addr, capacity, conns) in snapshot.iter() {
            if *capacity <= 0 || *conns as f64 / (*capacity as f64) < 0.8 {
                return addr.clone();
            }
        }

        // 2) 全部过载：取负载率最低的一台；负载率并列时按调度顺序取靠前的，
        //    并用轮转在**并列**项之间分摊，避免永远打到同一台。
        let mut best: Vec<&str> = Vec::new();
        let mut best_ratio = f64::MAX;
        for (addr, capacity, conns) in snapshot.iter() {
            let ratio = if *capacity <= 0 {
                0.0
            } else {
                *conns as f64 / *capacity as f64
            };
            if ratio + f64::EPSILON < best_ratio {
                best_ratio = ratio;
                best.clear();
                best.push(addr);
            } else if (ratio - best_ratio).abs() <= f64::EPSILON {
                best.push(addr);
            }
        }
        if best.is_empty() {
            return self.relay_servers[0].clone();
        }
        if best.len() == 1 {
            return best[0].to_owned();
        }
        let i = ROTATION_RELAY_SERVER.fetch_add(1, Ordering::SeqCst) % best.len();
        best[i].to_owned()
    }

    /// hbbs 本地管理命令（见下方 `check_cmd` 与 `h` 帮助）；判断回环连接是否命令通道。
    const ADMIN_CMDS: &[&str] = &[
        "h",
        "relay-servers",
        "rs",
        "reload-geo",
        "rg",
        "ip-blocker",
        "ib",
        "ip-changes",
        "ic",
        "always-use-relay",
        "aur",
        "test-geo",
        "tg",
        "must-login",
        "ml",
    ];

    async fn check_cmd(&self, cmd: &str) -> String {
        use std::fmt::Write as _;

        let mut res = "".to_owned();
        let mut fds = cmd.trim().split(' ');
        match fds.next() {
            Some("h") => {
                res = format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                    "relay-servers(rs) <separated by ,>",
                    "reload-geo(rg)",
                    "ip-blocker(ib) [<ip>|<number>] [-]",
                    "ip-changes(ic) [<id>|<number>] [-]",
                    "always-use-relay(aur) [Y|N]",
                    "test-geo(tg) <ip1> <ip2>",
                    "must-login(ml) [Y|N]",
                )
            }
            Some("relay-servers" | "rs") => {
                if let Some(rs) = fds.next() {
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    for ip in self.relay_servers.iter() {
                        let _ = writeln!(res, "{ip}");
                    }
                }
            }
            Some("ip-blocker" | "ib") => {
                let mut lock = IP_BLOCKER.lock().await;
                lock.retain(|&_, (a, b)| {
                    a.1.elapsed().as_secs() <= IP_BLOCK_DUR
                        || b.1.elapsed().as_secs() <= DAY_SECONDS
                });
                res = format!("{}\n", lock.len());
                let ip = fds.next();
                let mut start = ip.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if start < 0 {
                    if let Some(ip) = ip {
                        if let Some((a, b)) = lock.get(ip) {
                            let _ = writeln!(
                                res,
                                "{}/{}s {}/{}s",
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                        if fds.next() == Some("-") {
                            lock.remove(ip);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((ip, (a, b))) = x {
                            let _ = writeln!(
                                res,
                                "{}: {}/{}s {}/{}s",
                                ip,
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                    }
                }
            }
            Some("ip-changes" | "ic") => {
                let mut lock = IP_CHANGES.lock().await;
                lock.retain(|&_, v| v.0.elapsed().as_secs() < IP_CHANGE_DUR_X2 && v.1.len() > 1);
                res = format!("{}\n", lock.len());
                let id = fds.next();
                let mut start = id.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if !(0..=10_000_000).contains(&start) {
                    if let Some(id) = id {
                        if let Some((tm, ips)) = lock.get(id) {
                            let _ = writeln!(res, "{}s {:?}", tm.elapsed().as_secs(), ips);
                        }
                        if fds.next() == Some("-") {
                            lock.remove(id);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((id, (tm, ips))) = x {
                            let _ = writeln!(res, "{}: {}s {:?}", id, tm.elapsed().as_secs(), ips,);
                        }
                    }
                }
            }
            Some("always-use-relay" | "aur") => {
                if let Some(rs) = fds.next() {
                    if rs.to_uppercase() == "Y" {
                        ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
                    } else {
                        ALWAYS_USE_RELAY.store(false, Ordering::SeqCst);
                    }
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    let _ = writeln!(
                        res,
                        "ALWAYS_USE_RELAY: {:?}",
                        ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                    );
                }
            }
            Some("test-geo" | "tg") => {
                if let Some(rs) = fds.next() {
                    if let Ok(a) = rs.parse::<IpAddr>() {
                        if let Some(rs) = fds.next() {
                            if let Ok(b) = rs.parse::<IpAddr>() {
                                res = format!("{:?}", self.get_relay_server(a, b).await);
                            }
                        } else {
                            res = format!("{:?}", self.get_relay_server(a, a).await);
                        }
                    }
                }
            }
            Some("must-login" | "ml") => {
                if let Some(rs) = fds.next() {
                    if rs.to_uppercase() == "Y" {
                        MUST_LOGIN.store(true, Ordering::SeqCst);
                    } else {
                        MUST_LOGIN.store(false, Ordering::SeqCst);
                    }
                } else {
                    let _ = writeln!(res, "MUST_LOGIN: {:?}", MUST_LOGIN.load(Ordering::SeqCst));
                }
            }
            _ => {}
        }
        res
    }

    async fn handle_listener2(&self, stream: TcpStream, addr: SocketAddr) {
        let mut rs = self.clone();
        let ip = try_into_v4(addr).ip();
        let mut stream = stream;
        if ip.is_loopback() {
            // 回环连接历来走本地管理命令通道（check_cmd）。但同机客户端也会从
            // 127.0.0.1 拨进 31115：一律按命令处理会把 NAT 测试连接读走并关闭。
            // 先用 peek 看首段字节是否像命令。
            let mut peek_buf = [0u8; 16];
            let peeked = timeout(1000, stream.peek(&mut peek_buf)).await;
            let is_admin_cmd = matches!(
                peeked,
                Ok(Ok(n)) if looks_like_admin_cmd(&peek_buf[..n], Self::ADMIN_CMDS)
            );
            if is_admin_cmd {
                tokio::spawn(async move {
                    let mut stream = stream;
                    let mut buffer = [0; 1024];
                    if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                        if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                            let res = rs.check_cmd(data).await;
                            stream.write(res.as_bytes()).await.ok();
                        }
                    }
                });
                return;
            }
            // 不像管理命令：继续按正常 NAT 辅助端口处理。
        }
        let stream = FramedStream::from(stream, addr);
        tokio::spawn(async move {
            let mut stream = stream;
            if let Some(Ok(bytes)) = stream.next_timeout(30_000).await {
                if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                    match msg_in.union {
                        Some(rendezvous_message::Union::TestNatRequest(_)) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_test_nat_response(TestNatResponse {
                                port: addr.port() as _,
                                ip: addr.ip().to_canonical().to_string().into_bytes().into(),
                                ..Default::default()
                            });
                            stream.send(&msg_out).await.ok();
                        }
                        Some(rendezvous_message::Union::OnlineRequest(or)) => {
                            allow_err!(rs.handle_online_request(&mut stream, or.peers).await);
                        }
                        _ => {}
                    }
                }
            }
        });
    }

    async fn handle_listener(&self, stream: TcpStream, addr: SocketAddr, key: &str, ws: bool) {
        log::debug!("Tcp connection from {:?}, ws: {}", addr, ws);
        let mut rs = self.clone();
        let key = key.to_owned();
        tokio::spawn(async move {
            allow_err!(rs.handle_listener_inner(stream, addr, &key, ws).await);
        });
    }

    #[inline]
    async fn handle_listener_inner(
        &mut self,
        stream: TcpStream,
        mut addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let mut sink;
        if ws {
            use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
            let callback = |req: &Request, response: Response| {
                let headers = req.headers();
                let real_ip = headers
                    .get("X-Real-IP")
                    .or_else(|| headers.get("X-Forwarded-For"))
                    .and_then(|header_value| header_value.to_str().ok());
                if let Some(ip) = real_ip {
                    if ip.contains('.') {
                        addr = format!("{ip}:0").parse().unwrap_or(addr);
                    } else {
                        addr = format!("[{ip}]:0").parse().unwrap_or(addr);
                    }
                }
                Ok(response)
            };
            let ws_stream = tokio_tungstenite::accept_hdr_async(stream, callback).await?;
            let (a, mut b) = ws_stream.split();
            sink = Some(Sink::Wss(SafeWsSink {
                sink: a,
                encrypt: None,
            }));
            while let Ok(Some(Ok(msg))) = timeout(30_000, b.next()).await {
                if let tungstenite::Message::Binary(bytes) = msg {
                    if !self.handle_tcp(&bytes, &mut sink, addr, key, ws).await {
                        break;
                    }
                }
            }
        } else {
            // 传输层混淆：配置了 RUSTDESK_OBFS_KEY / OBFS_KEY 时自动启用，
            // 未配置时与旧实现逐字节一致（保持与旧客户端互通）。
            let (a, mut b) = Framed::new(stream, BytesCodec::new_obfs()).split();
            sink = Some(Sink::Tss(SafeTcpStreamSink {
                sink: a,
                encrypt: None,
            }));
            // Avoid key exchange if answering on nat helper port
            if !key.is_empty() {
                self.key_exchange_phase1(addr, &mut sink).await;
            }
            while let Ok(Some(Ok(mut bytes))) = timeout(30_000, b.next()).await {
                // log::debug!("receive tcp data from {:?} {:?}", addr, bytes);
                if let Some(Sink::Tss(s)) = sink.as_mut() {
                    if let Some(key) = s.encrypt.as_mut() {
                        if let Err(err) = key.dec(&mut bytes) {
                            log::error!("dec tcp data from {:?} err: {:?}", addr, err);
                            break;
                        }
                    }
                }
                if !self.handle_tcp(&bytes, &mut sink, addr, key, ws).await {
                    break;
                }
            }
        }
        if sink.is_none() {
            self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        }
        log::debug!("Tcp connection from {:?} closed", addr);
        Ok(())
    }

    #[inline]
    async fn get_pk(&mut self, version: &str, id: String) -> Bytes {
        if version.is_empty() || self.inner.sk.is_none() {
            Bytes::new()
        } else {
            match self.pm.get(&id).await {
                Some(peer) => {
                    let pk = peer.read().await.pk.clone();
                    sign::sign(
                        &hbb_common::message_proto::IdPk {
                            id,
                            pk,
                            ..Default::default()
                        }
                        .write_to_bytes()
                        .unwrap_or_default(),
                        self.inner.sk.as_ref().unwrap(),
                    )
                    .into()
                }
                _ => Bytes::new(),
            }
        }
    }

    #[inline]
    fn get_server_sk(key: &str) -> (String, Option<sign::SecretKey>) {
        let mut out_sk = None;
        let mut key = key.to_owned();
        if let Ok(sk) = base64::decode(&key) {
            if sk.len() == sign::SECRETKEYBYTES {
                log::info!("The key is a crypto private key");
                key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
                let mut tmp = [0u8; sign::SECRETKEYBYTES];
                tmp[..].copy_from_slice(&sk);
                out_sk = Some(sign::SecretKey(tmp));
            }
        }

        if key.is_empty() || key == "-" || key == "_" {
            let (pk, sk) = crate::common::gen_sk(0);
            out_sk = sk;
            if !key.is_empty() {
                key = pk;
            }
        }

        if !key.is_empty() {
            log::info!("Key: {}", key);
        }
        (key, out_sk)
    }

    #[inline]
    fn is_lan(&self, addr: SocketAddr) -> bool {
        match addr {
            SocketAddr::V4(v4) => {
                let ip = *v4.ip();
                self.inner.mask.iter().any(|network| network.contains(ip))
            }
            SocketAddr::V6(v6) => {
                if let Some(v4) = v6.ip().to_ipv4() {
                    self.inner.mask.iter().any(|network| network.contains(v4))
                } else {
                    false
                }
            }
        }
    }

    async fn key_exchange_phase1(&mut self, addr: SocketAddr, sink: &mut Option<Sink>) {
        let mut msg_out = RendezvousMessage::new();
        log::debug!("KeyExchange phase 1: send our pk for this tcp connection in a message signed with our server key");
        let sk = &self.inner.sk;
        match sk {
            Some(sk) => {
                let our_pk_b = self.inner.secure_tcp_pk_b.clone();
                let sm = sign::sign(&our_pk_b.0, &sk);

                let bytes_sm = Bytes::from(sm);
                msg_out.set_key_exchange(KeyExchange {
                    keys: vec![bytes_sm],
                    ..Default::default()
                });
                log::trace!(
                    "KeyExchange {:?} -> bytes: {:?}",
                    addr,
                    hex::encode(Bytes::from(msg_out.write_to_bytes().unwrap()))
                );
                Self::send_to_sink(sink, msg_out).await;
            }
            None => {}
        }
    }
}

async fn check_relay_servers(rs0: Arc<RelayServers>, tx: Sender) {
    let mut futs = Vec::new();
    // 存活结果按 rs0 的**下标**回填，而不是"探测完就 push"。
    // 早先的写法顺序 = 探测完成先后，等于把 api-server 排好的调度顺序彻底打乱，
    // 于是人工权重/调度权重在最终选路上看不出任何效果。
    let alive: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(vec![None; rs0.len()]));
    let loads = Arc::new(Mutex::new(HashMap::new()));
    for (i, x) in rs0.iter().enumerate() {
        let mut host = x.to_owned();
        if !host.contains(':') {
            host = format!("{}:{}", host, config::RELAY_PORT);
        }
        let alive = alive.clone();
        let loads = loads.clone();
        let x = x.clone();
        futs.push(tokio::spawn(async move {
            // Check relay liveness via FramedStream (existing behavior)
            let is_alive = FramedStream::new(&host, None, CHECK_RELAY_TIMEOUT).await.is_ok();
            if is_alive {
                if let Some(slot) = alive.lock().await.get_mut(i) {
                    *slot = Some(x);
                }
                // Query load via raw TCP: write the status probe, read the JSON response.
                // 必须保持裸 TcpStream：FramedStream 会先发混淆握手，hbbr 收到后会把
                // 它当成一条中继连接去等 RequestRelay，而不是状态查询。
                use hbb_common::tokio::io::AsyncWriteExt;
                use hbb_common::tokio::io::AsyncReadExt;
                if let Ok(mut raw) = hbb_common::tokio::net::TcpStream::connect(&host).await {
                    let _ = raw.write(relay_status_probe()).await;
                    let mut buf = [0u8; 128];
                    if let Ok(Ok(n)) = hbb_common::timeout(2000, raw.read(&mut buf)).await {
                        let text = String::from_utf8_lossy(&buf[..n]);
                        if let Some(start) = text.find("connections") {
                            let colon = text[start..].find(':').map(|i| start + i + 1).unwrap_or(0);
                            if colon > 0 {
                                let val_end = text[colon..].find(|c: char| !c.is_digit(10))
                                    .map(|i| colon + i)
                                    .unwrap_or(n);
                                if let Ok(conns) = text[colon..val_end].trim().parse::<i32>() {
                                    loads.lock().await.insert(host, conns);
                                }
                            }
                        }
                    }
                }
            }
        }));
    }
    join_all(futs).await;
    log::debug!("check_relay_servers");
    // 按调度顺序收集存活项（下标顺序 = rs0 顺序）
    let rs: RelayServers = {
        let slots = alive.lock().await;
        slots.iter().flatten().cloned().collect()
    };
    if !rs.is_empty() {
        tx.send(Data::RelayServers(rs)).ok();
    }
    let loads = std::mem::take(&mut *loads.lock().await);
    if !loads.is_empty() {
        tx.send(Data::RelayLoads(loads)).ok();
    }
}

// temp solution to solve udp socket failure
async fn test_hbbs(addr: SocketAddr) -> ResultType<()> {
    let mut addr = addr;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }

    let mut socket = FramedSocket::new(config::Config::get_any_listen_addr(addr.is_ipv4())).await?;
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_peer(RegisterPeer {
        id: "(:test_hbbs:)".to_owned(),
        ..Default::default()
    });
    let mut last_time_recv = Instant::now();

    let mut timer = interval(Duration::from_secs(1));
    loop {
        tokio::select! {
          _ = timer.tick() => {
              if last_time_recv.elapsed().as_secs() > 12 {
                  bail!("Timeout of test_hbbs");
              }
              socket.send(&msg_out, addr).await?;
          }
          Some(Ok((bytes, _))) = socket.next() => {
              if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                 log::trace!("Recv {:?} of test_hbbs", msg_in);
                 last_time_recv = Instant::now();
              }
          }
        }
    }
}

#[inline]
async fn send_rk_res(
    socket: &mut FramedSocket,
    addr: SocketAddr,
    res: register_pk_response::Result,
) -> ResultType<()> {
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_pk_response(RegisterPkResponse {
        result: res.into(),
        ..Default::default()
    });
    socket.send(&msg_out, addr).await
}

async fn create_udp_listener(port: i32, rmem: usize) -> ResultType<FramedSocket> {
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port as _);
    if let Ok(s) = FramedSocket::new_reuse(&addr, true, rmem).await {
        log::debug!("listen on udp {:?}", s.local_addr());
        return Ok(s);
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port as _);
    let s = FramedSocket::new_reuse(&addr, true, rmem).await?;
    log::debug!("listen on udp {:?}", s.local_addr());
    Ok(s)
}

#[inline]
async fn create_tcp_listener(port: i32) -> ResultType<TcpListener> {
    let s = listen_any(port as _).await?;
    log::debug!("listen on tcp {:?}", s.local_addr());
    Ok(s)
}

fn get_symetric_key_from_msg(
    our_sk_b: [u8; 32],
    their_pk_b: [u8; 32],
    sealed_value: &[u8; 48],
) -> [u8; 32] {
    let their_pk_b = box_::PublicKey(their_pk_b);
    let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
    let sk = box_::SecretKey(our_sk_b);
    let key = box_::open(sealed_value, &nonce, &their_pk_b, &sk);
    match key {
        Ok(key) => {
            let mut key_array = [0u8; 32];
            key_array.copy_from_slice(&key);
            key_array
        }
        Err(e) => panic!("Error while opening the seal key{:?}", e),
    }
}