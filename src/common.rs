use clap::App;
use hbb_common::{
    allow_err, anyhow::{Context, Result}, get_version_number, log, tokio, ResultType
};
use ini::Ini;
use sodiumoxide::crypto::sign;
use std::{
    io::prelude::*,
    io::Read,
    net::SocketAddr,
    time::{Instant, SystemTime},
};

/// Default ports used by hbbs/hbbr (NAT=11115, rendezvous=11116,
/// relay=11117, rendezvous WebSocket=11118, relay WebSocket=11119).
pub const DEFAULT_RENDEZVOUS_PORT: i32 = 11116;
pub const DEFAULT_RELAY_PORT: i32 = 11117;

#[allow(dead_code)]
pub(crate) fn get_expired_time() -> Instant {
    let now = Instant::now();
    now.checked_sub(std::time::Duration::from_secs(3600))
        .unwrap_or(now)
}

#[allow(dead_code)]
pub(crate) fn test_if_valid_server(host: &str, name: &str) -> ResultType<SocketAddr> {
    use std::net::ToSocketAddrs;
    let res = if host.contains(':') {
        host.to_socket_addrs()?.next().context("")
    } else {
        format!("{}:{}", host, 0)
            .to_socket_addrs()?
            .next()
            .context("")
    };
    if res.is_err() {
        log::error!("Invalid {} {}: {:?}", name, host, res);
    }
    res
}

#[allow(dead_code)]
pub(crate) fn get_servers(s: &str, tag: &str) -> Vec<String> {
    let servers: Vec<String> = s
        .split(',')
        .filter(|x| !x.is_empty() && test_if_valid_server(x, tag).is_ok())
        .map(|x| x.to_owned())
        .collect();
    log::info!("{}={:?}", tag, servers);
    servers
}

#[allow(dead_code)]
#[inline]
fn arg_name(name: &str) -> String {
    name.to_uppercase().replace('_', "-")
}

/// 把 `.env` 里的键值加载进进程环境（键保持原样，不做 `arg_name` 规范化）。
///
/// hbbr 是独立 binary，不走 `init_args()`；历史上它在 `node_agent::start()`
/// **之后**才读 .env，导致 `RD_API_SERVER` / `RD_NODE_KEY` / `RD_NODE_SECRET`
/// 等全部读不到，集群 agent 静默不启动。
pub fn load_env_file() {
    if let Ok(v) = Ini::load_from_file(".env") {
        if let Some(section) = v.section(None::<String>) {
            section.iter().for_each(|(k, v)| std::env::set_var(k, v));
        }
    }
}

#[allow(dead_code)]
pub fn init_args(args: &str, name: &str, about: &str) {
    let matches = App::new(name)
        .version(crate::version::VERSION)
        .author("Purslane Ltd. <info@rustdesk.com>")
        .about(about)
        .args_from_usage(args)
        .get_matches();
    if let Ok(v) = Ini::load_from_file(".env") {
        if let Some(section) = v.section(None::<String>) {
            section.iter().for_each(|(k, v)| {
                // 原始键（RD_API_SERVER）与启动参数规范键（RD-API-SERVER）都要设上：
                // node_agent 直接读 RD_* 变量，只设规范化后的键会让它读不到。
                std::env::set_var(k, v);
                std::env::set_var(arg_name(k), v);
            });
        }
    }
    if let Some(config) = matches.value_of("config") {
        if let Ok(v) = Ini::load_from_file(config) {
            if let Some(section) = v.section(None::<String>) {
                section
                    .iter()
                    .for_each(|(k, v)| std::env::set_var(arg_name(k), v));
            }
        }
    }
    for (k, v) in matches.args {
        if let Some(v) = v.vals.first() {
            std::env::set_var(arg_name(k), v.to_string_lossy().to_string());
        }
    }
}

/// 反向兼容端口（21115-21119 基址）：未配置、非法或与主端口相同时返回 None。
///
/// 显式开启后 hbbs/hbbr 会在老端口区间再监听一套，供只放行老端口的防火墙使用；
/// 两套端口共用同一份 PeerMap / 中继表，跨端口注册的两端仍能互相打洞。
#[allow(dead_code)]
pub fn legacy_port(listen_port: i32) -> Option<i32> {
    let p = get_arg("legacy-port").trim().parse::<i32>().unwrap_or(0);
    if p >= 3 && p != listen_port {
        Some(p)
    } else {
        None
    }
}

#[allow(dead_code)]
#[inline]
pub fn get_arg(name: &str) -> String {
    get_arg_or(name, "".to_owned())
}

#[allow(dead_code)]
#[inline]
pub fn get_arg_or(name: &str, default: String) -> String {
    std::env::var(arg_name(name)).unwrap_or(default)
}

#[allow(dead_code)]
#[inline]
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|x| x.as_secs())
        .unwrap_or_default()
}

pub fn gen_sk(wait: u64) -> (String, Option<sign::SecretKey>) {
    let sk_file = "id_ed25519";
    if wait > 0 && !std::path::Path::new(sk_file).exists() {
        std::thread::sleep(std::time::Duration::from_millis(wait));
    }
    if let Ok(mut file) = std::fs::File::open(sk_file) {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            let contents = contents.trim();
            let sk = base64::decode(contents).unwrap_or_default();
            if sk.len() == sign::SECRETKEYBYTES {
                let mut tmp = [0u8; sign::SECRETKEYBYTES];
                tmp[..].copy_from_slice(&sk);
                let pk = base64::encode(&tmp[sign::SECRETKEYBYTES / 2..]);
                log::info!("Private key comes from {}", sk_file);
                return (pk, Some(sign::SecretKey(tmp)));
            } else {
                // don't use log here, since it is async
                println!("Fatal error: malformed private key in {sk_file}.");
                std::process::exit(1);
            }
        }
    } else {
        let gen_func = || {
            let (tmp, sk) = sign::gen_keypair();
            (base64::encode(tmp), sk)
        };
        let (mut pk, mut sk) = gen_func();
        for _ in 0..300 {
            if !pk.contains('/') && !pk.contains(':') {
                break;
            }
            (pk, sk) = gen_func();
        }
        let pub_file = format!("{sk_file}.pub");
        if let Ok(mut f) = std::fs::File::create(&pub_file) {
            f.write_all(pk.as_bytes()).ok();
            if let Ok(mut f) = std::fs::File::create(sk_file) {
                let s = base64::encode(&sk);
                if f.write_all(s.as_bytes()).is_ok() {
                    log::info!("Private/public key written to {}/{}", sk_file, pub_file);
                    log::debug!("Public key: {}", pk);
                    return (pk, Some(sk));
                }
            }
        }
    }
    ("".to_owned(), None)
}

#[cfg(unix)]
pub async fn listen_signal() -> Result<()> {
    use hbb_common::tokio;
    use hbb_common::tokio::signal::unix::{signal, SignalKind};

    tokio::spawn(async {
        let mut s = signal(SignalKind::terminate())?;
        let terminate = s.recv();
        let mut s = signal(SignalKind::interrupt())?;
        let interrupt = s.recv();
        let mut s = signal(SignalKind::quit())?;
        let quit = s.recv();

        tokio::select! {
            _ = terminate => {
                log::info!("signal terminate");
            }
            _ = interrupt => {
                log::info!("signal interrupt");
            }
            _ = quit => {
                log::info!("signal quit");
            }
        }
        Ok(())
    })
    .await?
}

#[cfg(not(unix))]
pub async fn listen_signal() -> Result<()> {
    let () = std::future::pending().await;
    unreachable!();
}


pub fn check_software_update() {
    const ONE_DAY_IN_SECONDS: u64 = 60 * 60 * 24;
    std::thread::spawn(move || loop {
        std::thread::spawn(move || allow_err!(check_software_update_()));
        std::thread::sleep(std::time::Duration::from_secs(ONE_DAY_IN_SECONDS));
    });
}

#[tokio::main(flavor = "current_thread")]
async fn check_software_update_() -> hbb_common::ResultType<()> {
    let (request, url) = hbb_common::version_check_request(hbb_common::VER_TYPE_RUSTDESK_SERVER.to_string());
    let latest_release_response = reqwest::Client::builder().build()?
        .post(url)
        .json(&request)
        .send()
        .await?;

    let bytes = latest_release_response.bytes().await?;
    let resp: hbb_common::VersionCheckResponse = serde_json::from_slice(&bytes)?;
    let response_url = resp.url;
    let latest_release_version = response_url.rsplit('/').next().unwrap_or_default();
    if get_version_number(&latest_release_version) > get_version_number(crate::version::VERSION) {
       log::info!("new version is available: {}", latest_release_version);
    }
    Ok(())
}
// ---- 传输层混淆（obfs）相关 ----

/// 混淆是否启用：**默认启用**（未配置时使用 hbb_common 内置默认 key）。
/// 需要私有口令或关闭时，用环境变量 `RUSTDESK_OBFS_KEY`（或 `OBFS_KEY`）；
/// 设为 `off`/`none`/`0`/`false`/`no` 表示显式关闭。docker `-e` 与 `.env` 两种都通：
/// hbbr 走 `common::load_env_file()`，hbbs 走 `init_args()` 内部读 `.env`，
/// 两者都以原始键名 `set_var`，所以 `configured_key()` 能直接读到。
///
/// **不要用 `-c 配置文件` 里的 `obfs-key`**：`arg_name()` 会把下划线换成连字符
/// 得到 `OBFS-KEY`，而 `hbb_common::obfs::configured_key()` 查的是 `OBFS_KEY`，
/// 静默读不到；且 hbbr 本来就不支持 `-c`。部署统一走环境变量。
///
/// 注意：两端必须同一条口令（同默认、或同显式值）；一端显式关闭时另一端也要关闭，
/// 否则握手失败。
pub fn obfs_enabled() -> bool {
    hbb_common::obfs::configured_key().is_some()
}

/// hbbs 探测 hbbr 负载时使用的 8 字节魔数（启用混淆时）。
///
/// 旧实现只发一个 `0x00` 字节，hbbr 靠「首字节是否为 0x00」区分状态查询与中继连接。
/// 启用混淆后该判据失效：混淆握手的第一字节是随机 salt，有 1/256 的概率恰好等于
/// 0x00，于是 hbbr 会把一条真实中继连接当成状态查询写回 JSON 并断开
/// （表现为约 0.4% 的中继连接随机失败）。因此启用混淆时改用 8 字节魔数，
/// 误判概率降到 2^-64。
pub const RELAY_STATUS_MAGIC: &[u8] = b"\x00RDSTAT1";

/// 未启用混淆时沿用旧的一字节探测，保持与旧版 hbbr 逐字节互通。
#[allow(dead_code)] // 仅 hbbs 使用，hbbr 也编译本模块
pub const RELAY_STATUS_LEGACY: &[u8] = &[0x00];

/// hbbs 实际写入探测连接的字节。
#[allow(dead_code)] // 仅 hbbs 使用，hbbr 也编译本模块
pub fn relay_status_probe() -> &'static [u8] {
    if obfs_enabled() {
        RELAY_STATUS_MAGIC
    } else {
        RELAY_STATUS_LEGACY
    }
}

/// 判断回环连接的首段字节是否像一条本地管理命令。
///
/// 回环连接历来被当作本地管理命令通道（`check_cmd`）。但同一台机器上的客户端
/// 也可能从 `127.0.0.1` 拨进本服务，若一律按命令处理，会把真实的中继 / NAT 辅助
/// 连接读走并直接关闭。
///
/// 判据取「全部字节是可打印 ASCII」且「首个 token 是已知命令或其前缀」。中继帧
/// （未启用混淆时首字节是 protobuf tag）与混淆握手（16 字节随机 salt）同时满足
/// 两条的概率可忽略；允许前缀是为了容忍命令被拆成多个 TCP 段。
pub fn looks_like_admin_cmd(buf: &[u8], cmds: &[&str]) -> bool {
    // 单字节无法区分「只有一个字符的管理命令」与中继帧头（帧头长度字节可以是
    // 任意 ASCII，如 0x68 = 'h'），要求命令至少带一个终止符。
    if buf.len() < 2
        || !buf
            .iter()
            .all(|b| b.is_ascii_graphic() || *b == b' ' || *b == b'\n' || *b == b'\r')
    {
        return false;
    }
    let text = String::from_utf8_lossy(buf);
    let token = match text
        .trim_start()
        .split(|c: char| c.is_ascii_whitespace())
        .next()
    {
        Some(t) if !t.is_empty() => t,
        _ => return false,
    };
    cmds.iter()
        .any(|cmd| *cmd == token || (cmd.len() > token.len() && cmd.starts_with(token)))
}
