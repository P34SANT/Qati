# Qati

[![Latest Release](https://img.shields.io/github/v/release/P34SANT/Qati?label=download)](https://github.com/P34SANT/Qati/releases/latest)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%2F%2011%20(x64)-blue)](https://github.com/P34SANT/Qati/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Qati combines multiple internet connections on a Windows 10/11 PC—such as USB-tethered phones, Wi-Fi, and Ethernet—so downloads and apps can pull data from all of them at the same time instead of relying on a single adapter.

- **Use all connections together:** Spread downloads across USB phone hotspots, Wi-Fi, and wired Ethernet at once.
- **Flexible routing modes:** Combine connections only for selected apps (Steam and common downloaders are preconfigured), route all Windows traffic, or run a local proxy without changing system routes.
- **Multi-connection HTTP downloads:** Large HTTP downloads are split into parallel byte ranges across active connections, and stalled ranges are retried automatically on working adapters.
- **Live speed view & data limits:** Dark interface with selectable accent colors, live `MB/s` speed chart, per-adapter usage bars, optional data caps per SIM/adapter, and system tray support.
- **Reusable Rust library & CLI proxy:** Embed `QatiEngine` directly into another Rust project without GUI dependencies, or run `qati.exe` from the command line as a local SOCKS5/HTTP proxy.

---

## Install (Windows 10 / 11)

1. Download **`Qati-v1.0.1-windows-x64.zip`** from the [Releases](https://github.com/P34SANT/Qati/releases) page.
2. Extract all files into one folder (keep **`wintun.dll`** in the same folder as **`qati.exe`**).
3. Connect your USB phones (with USB tethering turned on), Wi-Fi, and/or Ethernet.
4. Run **`qati.exe`**. Accept the Administrator prompt if you want to use VPN modes (`Proxy Only` mode works without Administrator rights).
5. Pick a mode and click **START**.

#### Or install with Scoop

```powershell
scoop bucket add qati https://github.com/P34SANT/Qati
scoop install qati
```

### Routing Modes

| Mode | Needs Admin? | What it does |
| --- | --- | --- |
| **VPN Whitelist** | Yes | Only apps in your whitelist combine connections; other apps use your primary adapter normally. |
| **Global VPN** | Yes | Routes all Windows traffic through Qati across your active adapters. |
| **Proxy Only** | No | Starts a local SOCKS5 + HTTP proxy (`127.0.0.1:1080` by default) without creating a virtual VPN adapter. |
| **VPN + Proxy** | Yes | Runs both the virtual VPN adapter and the local SOCKS5 + HTTP proxy together. |

<details>
<summary>Build from Source</summary>

Requires Rust (MSVC toolchain) and the Windows SDK (`rc.exe` from Visual Studio C++ Build Tools).

```powershell
git clone https://github.com/P34SANT/Qati.git
cd Qati
cargo build --release
```

Keep `wintun.dll` in the same folder as `target\release\qati.exe` when running VPN modes.

</details>

---

## Command-Line Options

You can run Qati without a window or test adapters directly from PowerShell / Command Prompt:

```powershell
# Run as a background SOCKS5 + HTTP proxy on port 1080 (no GUI, no saved config changes)
qati.exe --headless --proxy-only --port 1080

# Same, with experimental speed options enabled for this session
qati.exe --headless --proxy-only --port 1080 --boost

# List detected network adapters and exit
qati.exe --list

# Run an offline local loopback throughput test
qati.exe --benchmark-local

# Benchmark an HTTP URL across active adapters
qati.exe --benchmark http://example.com/testfile.bin --size-mb 16 --streams 6
```

---

## Using `QatiEngine` in Your App

Other download managers and tools can use Qati either as a Rust library (without GUI packages) or as a local proxy process.

### Option 1: Rust Library (No GUI)

Add `qati` with `default-features = false` so `iced` and `tray-icon` are not compiled:

```toml
[dependencies]
qati = { git = "https://github.com/P34SANT/Qati", default-features = false }
tokio = { version = "1", features = ["full"] }
```

#### Open TCP connections across active adapters (no Admin or Wintun required)

```rust
use qati::{ExperimentalConfig, OutputMode, QatiEngine};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let engine = QatiEngine::builder()
        .output_mode(OutputMode::ProxyOnly)
        .experimental(ExperimentalConfig {
            enabled: true,
            ..Default::default()
        })
        .build();

    let mut conn = engine.dial_tcp("speed.cloudflare.com", 80).await?;
    println!("Connected on adapter: {}", conn.adapter_name());

    conn.write_all(b"HEAD / HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n")
        .await?;
    let mut buf = Vec::new();
    conn.read_to_end(&mut buf).await?;

    engine.shutdown();
    Ok(())
}
```

#### Start a local SOCKS5 + HTTP proxy inside your app

```rust
use qati::{OutputMode, QatiEngine};

async fn start_local_proxy() -> std::io::Result<QatiEngine> {
    let engine = QatiEngine::builder()
        .output_mode(OutputMode::ProxyOnly)
        .proxy_port(0) // 0 lets Windows pick a free port, or pass a fixed port like 19080
        .build();

    if let Some(addr) = engine.start_ready().await? {
        println!("SOCKS5 and HTTP proxy listening on {addr}");
    }
    Ok(engine)
}
```

#### Main `QatiEngine` Methods

| Method | Description |
| --- | --- |
| `QatiEngine::builder()` | Configures routing mode, proxy port, app whitelist, experimental options, and whether changes save to `qati.toml` (`false` by default). |
| `engine.dial_tcp(host, port)` | Connects a `ConnectedStream` (`AsyncRead + AsyncWrite`) over the best available adapter without starting VPN or proxy listeners. |
| `engine.dial_tcp_excluding(host, port, &[if_index])` | Connects while skipping specific adapter indices (useful when retrying a slow download chunk on another connection). |
| `engine.dial_tcp_on_adapter(name, host, port)` | Connects through a specific named adapter. |
| `engine.dial_addr(addr, sni_host)` | Connects to a `SocketAddr`; passing `sni_host` allows per-adapter DNS lookup when experimental edge selection is enabled. |
| `engine.start_ready()` / `start()` | Starts configured VPN/proxy services (`start_ready().await` waits until the listener is bound and returns the bound `SocketAddr`). |
| `engine.stop()` / `shutdown()` | Stops active listeners or shuts down the background runtime. |
| `engine.proxy_addr()` | Returns the active `ip:port` for SOCKS5 and HTTP proxy requests. |
| `engine.snapshot()` / `adapters()` | Reads current speeds, latencies, active connection counts, and byte totals per adapter. |
| `engine.set_adapter_enabled(name, bool)` | Turns an adapter on or off at runtime. |
| `engine.set_adapter_cap(name, cap_mb)` | Sets or clears an adapter's data limit in MB. |
| `engine.set_experimental(cfg)` | Updates experimental speed settings at runtime. |

### Option 2: Local Proxy for Any Language or Download Manager

Any app or CLI tool (Python, Go, C#, C++, Electron, `curl`, `aria2c`) can point to Qati's proxy port, which accepts both **SOCKS5** and **HTTP/HTTPS `CONNECT`** on the same port:

```powershell
# curl over SOCKS5 (Qati resolves DNS per adapter)
curl --socks5-hostname 127.0.0.1:1080 -O https://example.com/large-file.iso

# aria2c opening 16 connections spread across your adapters
aria2c -x 16 -s 16 --all-proxy="http://127.0.0.1:1080" https://example.com/large-file.iso
```

---

## How It Works

- **Sending traffic out specific adapters:** By default, Windows sends new connections through whichever network adapter has the lowest routing metric. Qati detects active IPv4 adapters via `GetAdaptersAddresses`, skips virtual adapters, binds each outbound socket to the chosen adapter's IPv4 address, and sets `IP_UNICAST_IF` so packets leave through that exact hardware interface.
- **Virtual network interface in VPN modes:** When VPN routing is active, Qati opens a Wintun adapter, installs split default routes (`0.0.0.0/1` and `128.0.0.0/1`) plus bypass routes for physical gateways, and reads TCP/UDP streams in user space with `ipstack` (included in `vendor/ipstack`) before forwarding each stream out a pinned physical socket.
- **Per-app whitelist matching:** Local sockets are matched to running `.exe` names using Windows IPv4 and IPv6 owner tables (`MIB_TCPTABLE_OWNER_PID`, `MIB_TCP6TABLE_OWNER_PID`, and UDP tables). Whitelisted apps use combined adapters, while non-whitelisted apps stay on your primary adapter. IPv6 `AAAA` DNS queries on combined traffic return an empty `NOERROR` reply so connections stay on IPv4 adapters that Qati can pin.
- **Adapter selection and stall recovery:** Qati tracks each adapter's recent download speed, minimum latency, active stream count, and periodic latency checks (`BBR-Headroom` by default, with `D-UCB1` and `Byte-Deficit` modes also available). If an adapter drops to zero throughput or stalls while other adapters are still transferring data, Qati temporarily stops assigning new streams to it and shifts work to healthier adapters, while giving cellular links room to ramp up gradually.
- **Parallel HTTP range downloads:** When a plain `HTTP/1.x` `GET` response is at least `2 MB` and advertises `Accept-Ranges: bytes`, Qati fetches remaining byte ranges in parallel across active adapters, puts chunks back together in order, and re-requests slow or broken chunks on another adapter.
- **DNS handling and optional speed settings:** DNS lookups query public resolvers and each adapter's own DNS servers over pinned UDP sockets, ignoring poisoned private/sinkhole replies (such as `10.10.34.x`) while waiting for a valid public IP. Enabling **Experimental Boosts** uses smaller `256 KB` HTTP chunks with faster replacement of slow chunks, tracks which CDN IP performs best per adapter, runs parallel DNS queries, and splits the initial port-`443` TLS `ClientHello` write into two segments.

---

## Common Questions

### How do I use Wi-Fi and mobile data (USB tethering) at the same time on Windows?
Connect to Wi-Fi, plug in one or more phones over USB with **USB tethering** enabled, open `qati.exe`, and click **START**. Windows normally routes everything through a single default adapter; Qati opens sockets on each enabled adapter so downloads use all of them together.

### How is Qati different from Speedify, Connectify Dispatch, or `dispatch-proxy`?
- **No remote server or subscription:** Tools like Speedify tunnel all packets to a paid remote VPN server. Qati runs 100% locally on your Windows PC with no account and no external server.
- **Per-app virtual adapter + proxy + HTTP chunking:** Older proxy-only tools like `dispatch-proxy` required manual SOCKS/HTTP proxy configuration in every app and are no longer maintained. Qati includes both a local SOCKS5/HTTP proxy and a Windows Wintun virtual adapter with per-app whitelist routing and built-in parallel HTTP range downloading.

### Can I combine connections for Steam or large downloads without increasing ping in online games?
Yes. Use **VPN Whitelist** mode. Only the `.exe` apps in your whitelist (such as `steam.exe`, browsers, or download managers) spread traffic across your connections, while games and voice chat stay on your primary connection.

### What kinds of downloads combine speeds across adapters?
Because Qati works without an external bonding server, a single TCP stream uses one adapter at a time. Downloads that open multiple connections—such as **Steam**, **epic/game launchers**, **torrent clients**, **IDM / `aria2c`**, **web browsers** loading multiple assets, and **`HTTP/1.x` file downloads (`>= 2 MB`) that support byte ranges**—pull across all enabled adapters at the same time.

---

## Configuration & Troubleshooting

- **Keep `wintun.dll` next to `qati.exe`:** VPN modes need `wintun.dll` in the same folder as `qati.exe` and Administrator permission to create the virtual adapter. If you cannot run as Administrator, switch to **Proxy Only** mode.
- **Settings & logs location:** Saved preferences and runtime diagnostic logs are stored in `%APPDATA%\qati\Qati\config\` (`qati.toml` and `qati-last.log`).

---

## License

MIT — see [LICENSE](LICENSE).
