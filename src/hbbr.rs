use clap::App;
mod common;
mod relay_server;
use flexi_logger::*;
use hbb_common::ResultType;
use relay_server::*;
mod node_agent;
mod version;
use common::DEFAULT_RELAY_PORT;

fn main() -> ResultType<()> {
    let _logger = Logger::try_with_env_or_str("info")?
        .log_to_stdout()
        .format(opt_format)
        .write_mode(WriteMode::Async)
        .start()?;
    // .env 必须在 node_agent::start 之前加载：agent 读的是 RD_* 环境变量，
    // 历史上两者顺序反了，导致 .env 里的 RD_API_SERVER / RD_NODE_KEY 全部读不到、
    // 集群 agent 静默不启动。
    common::load_env_file();
    let args = format!(
        "-p, --port=[NUMBER(default={DEFAULT_RELAY_PORT})] 'Sets the listening port'
        -l, --legacy-port=[NUMBER] 'Also listen on the legacy ports, base port (websocket=base+2), e.g. 21117'
        -k, --key=[KEY] 'Only allow the client with the same key'
        ",
    );
    let matches = App::new("hbbr")
        .version(version::VERSION)
        .author("Purslane Ltd. <info@rustdesk.com>")
        .about("RustDesk Relay Server")
        .args_from_usage(&args)
        .get_matches();
    // 集群 agent：注册到 api-server 并定期上报活跃连接数
    // 注册限速热更新回调，使 api-server 下发的限速配置能立即生效
    node_agent::set_limits_apply(relay_server::apply_limits);
    // 活跃连接数由 relay_server 自己维护，agent 心跳时实时取值（不再镜像到原子量）
    node_agent::set_conns_getter(relay_server::active_conns);
    // 带宽用「中继自身转发字节数」：Windows 没有 /proc，且这比主机网卡总量更准
    node_agent::set_bw_getter(relay_server::relay_bytes);
    node_agent::start("hbbr");
    let mut port = DEFAULT_RELAY_PORT;
    if let Ok(v) = std::env::var("PORT") {
        let v: i32 = v.parse().unwrap_or_default();
        if v > 0 {
            port = v + 1;
        }
    }
    let port_str = matches
        .value_of("port")
        .map(str::to_owned)
        .unwrap_or_else(|| port.to_string());
    let key = matches
        .value_of("key")
        .map(str::to_owned)
        .unwrap_or_else(|| std::env::var("KEY").unwrap_or_default());
    let legacy_port = matches
        .value_of("legacy-port")
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|v| *v >= 3);
    start(&port_str, &key, legacy_port)?;
    Ok(())
}

// machine-uid 0.2 的 build.rs 用 `#[cfg(target_os = "windows")]` 判断是否编译
// src/win.cpp，交叉编译（windows-gnu）时 build script 跑在 Linux host 上，
// cfg 不成立 -> 该 C 文件从未被编译，链接期缺 MachineUidIsWow64。
// 这里补一个等价的 Rust 实现；msvc 构建时 machine-uid 自己会编译 win.cpp，
// 故只在 gnu 下提供，避免重复定义。x64 二进制不属于 WOW64，返回 0 即可。
#[cfg(all(target_os = "windows", target_env = "gnu"))]
#[no_mangle]
pub extern "C" fn MachineUidIsWow64() -> i32 {
    0
}
