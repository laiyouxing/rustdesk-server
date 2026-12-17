//! 过渡期老端口兼容。
//!
//! 默认端口已从 21115-21119 迁到 31115-31119，但尚未升级的客户端仍在连老端口。
//! 这里在进程内为每个老端口起一个本地转发器，把流量交给新端口上的真实服务，
//! 这样 TCP / UDP 都只需要一份监听逻辑，不必在主循环里再挂第二套 listener。
//!
//! 生命周期由环境变量 `RUSTDESK_LEGACY_PORTS` 控制：默认开启；设为 `0` / `false`
//! / `n` / `no` 即关闭。过渡结束后直接删除本模块与两处调用即可完全切断。

use hbb_common::log;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const LEGACY_ENV: &str = "RUSTDESK_LEGACY_PORTS";
const UDP_CLIENT_IDLE: Duration = Duration::from_secs(120);
const UDP_BUF: usize = 64 * 1024;

fn enabled() -> bool {
    match std::env::var(LEGACY_ENV) {
        Ok(v) => !matches!(
            v.trim().to_lowercase().as_str(),
            "0" | "false" | "n" | "no" | ""
        ),
        Err(_) => true,
    }
}

/// 为 `(老端口, 新端口)` 列表各起一个转发器。任何一条起不来都只记日志、不影响主服务。
pub fn spawn(pairs: &[(u16, u16)]) {
    if !enabled() {
        log::info!("legacy ports disabled by {}", LEGACY_ENV);
        return;
    }
    for &(old, new) in pairs {
        if old == 0 || new == 0 || old == new {
            continue;
        }
        let tcp = spawn_tcp(old, new);
        let udp = spawn_udp(old, new);
        if !tcp && !udp {
            log::warn!(
                "legacy port {} is not available, skip forwarding to {}",
                old,
                new
            );
        }
    }
}

fn spawn_tcp(old: u16, new: u16) -> bool {
    let addr = SocketAddr::from(([0, 0, 0, 0], old));
    let dst = SocketAddr::from(([127, 0, 0, 1], new));
    std::thread::Builder::new()
        .name(format!("legacy-tcp-{}", old))
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    log::error!("legacy tcp {}: build runtime failed: {}", old, e);
                    return;
                }
            };
            rt.block_on(async move {
                let listener = match TcpListener::bind(addr).await {
                    Ok(l) => l,
                    Err(e) => {
                        log::warn!("legacy tcp {}: bind failed: {}", old, e);
                        return;
                    }
                };
                log::info!("legacy port {} tcp -> {}", old, new);
                loop {
                    let (inbound, peer) = match listener.accept().await {
                        Ok(v) => v,
                        Err(e) => {
                            log::warn!("legacy tcp {}: accept failed: {}", old, e);
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    tokio::spawn(async move {
                        let mut inbound = inbound;
                        match TcpStream::connect(dst).await {
                            Ok(mut upstream) => {
                                if let Err(e) =
                                    copy_bidirectional(&mut inbound, &mut upstream).await
                                {
                                    log::debug!("legacy tcp {} {}: {}", old, peer, e);
                                }
                            }
                            Err(e) => {
                                log::debug!("legacy tcp {} {}: upstream failed: {}", old, peer, e)
                            }
                        }
                    });
                }
            });
        })
        .map(|_| true)
        .unwrap_or_else(|e| {
            log::error!("legacy tcp {}: spawn thread failed: {}", old, e);
            false
        })
}

fn spawn_udp(old: u16, new: u16) -> bool {
    let addr = SocketAddr::from(([0, 0, 0, 0], old));
    let dst = SocketAddr::from(([127, 0, 0, 1], new));
    std::thread::Builder::new()
        .name(format!("legacy-udp-{}", old))
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    log::error!("legacy udp {}: build runtime failed: {}", old, e);
                    return;
                }
            };
            rt.block_on(async move {
                let listener = match UdpSocket::bind(addr).await {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        log::warn!("legacy udp {}: bind failed: {}", old, e);
                        return;
                    }
                };
                log::info!("legacy port {} udp -> {}", old, new);
                // 每个客户端一个上游 socket，回包才能按源地址送回去。
                let clients: Arc<Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>> =
                    Arc::new(Mutex::new(HashMap::new()));
                let mut buf = vec![0u8; UDP_BUF];
                loop {
                    let (n, src) = match listener.recv_from(&mut buf).await {
                        Ok(v) => v,
                        Err(e) => {
                            log::warn!("legacy udp {}: recv failed: {}", old, e);
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let upstream = {
                        // 锁内只做查表，不跨 await。
                        let guard = clients.lock().unwrap_or_else(|e| e.into_inner());
                        guard.get(&src).cloned()
                    };
                    let upstream = match upstream {
                        Some(s) => s,
                        None => {
                            let s = match UdpSocket::bind(("127.0.0.1", 0)).await {
                                Ok(s) => Arc::new(s),
                                Err(e) => {
                                    log::warn!("legacy udp {}: upstream bind failed: {}", old, e);
                                    continue;
                                }
                            };
                            if let Err(e) = s.connect(dst).await {
                                log::warn!("legacy udp {}: connect failed: {}", old, e);
                                continue;
                            }
                            clients
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(src, s.clone());
                            let s2 = s.clone();
                            let back = listener.clone();
                            let clients2 = clients.clone();
                            tokio::spawn(async move {
                                let mut rbuf = vec![0u8; UDP_BUF];
                                loop {
                                    match tokio::time::timeout(UDP_CLIENT_IDLE, s2.recv(&mut rbuf))
                                        .await
                                    {
                                        Ok(Ok(n)) => {
                                            if let Err(e) = back.send_to(&rbuf[..n], src).await {
                                                log::debug!(
                                                    "legacy udp {}: reply failed: {}",
                                                    old,
                                                    e
                                                );
                                                break;
                                            }
                                        }
                                        Ok(Err(e)) => {
                                            log::debug!(
                                                "legacy udp {}: upstream recv failed: {}",
                                                old,
                                                e
                                            );
                                            break;
                                        }
                                        Err(_) => break,
                                    }
                                }
                                clients2
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&src);
                            });
                            s
                        }
                    };
                    if let Err(e) = upstream.send(&buf[..n]).await {
                        log::debug!("legacy udp {}: forward failed: {}", old, e);
                    }
                }
            });
        })
        .map(|_| true)
        .unwrap_or_else(|e| {
            log::error!("legacy udp {}: spawn thread failed: {}", old, e);
            false
        })
}
