# Qati

Qati lets you combine multiple internet connections on one Windows PC—such as two USB-tethered phones, Wi-Fi, and Ethernet—into one faster virtual connection or local proxy. Apps like Steam, download managers, and web browsers can pull data across every plugged-in connection at the same time instead of getting stuck on a single adapter.

- **Use every connection together:** Download across USB hotspots, Wi-Fi, and wired links simultaneously without manually splitting downloads.
- **Per-app or whole-PC routing:** Pick exactly which apps combine connections (Steam and common downloaders are ready out of the box), route all Windows traffic, or run Proxy-Only mode.
- **Built-in download accelerator:** Large HTTP downloads are automatically split into parallel chunks across all active connections, and stalled chunks are retried on healthier links.
- **Live speed dashboard & tray mode:** Clean dark interface with selectable accent colors, live `MB/s` throughput graph, data caps per SIM/adapter, and minimize-to-tray support.
- **Reusable engine:** Other Rust apps and download managers can embed `QatiEngine` directly or launch Qati as a lightweight background proxy.

---

## Easy Install (Windows 10 / 11)

1. Go to the [Releases](https://github.com/P34SANT/Qati/releases) page and download **`Qati-v1.0.1-windows-x64.zip`**.
2. Extract all files into a folder (make sure **`wintun.dll`** stays in the same folder as **`qati.exe`**).
3. Plug in your USB phones (USB tethering enabled) and/or connect to Wi-Fi.
4. Double-click **`qati.exe`** and accept the Administrator prompt (needed only for the virtual VPN adapter; Proxy-Only mode also works without Admin).
5. Click **START** and start your download.

<details>
<summary>Optional: Build from Source</summary>

Requires Rust (MSVC toolchain) and Windows SDK (`rc.exe` is included with Visual Studio C++ Build Tools).

```powershell
git clone https://github.com/P34SANT/Qati.git
cd Qati
cargo build --release
```

Copy `target\release\qati.exe` and `assets\wintun.dll` into the same folder before running.

</details>

---

## Use `QatiEngine` in Your Own App

Other download managers, launchers, and tools can reuse Qati's connection combiner either directly in Rust (without pulling in any GUI dependencies) or as a headless local proxy sidecar.

### Option A: Embed `QatiEngine` in Rust (`no-GUI` library)

Add `qati` to your `Cargo.toml` with `default-features = false` so `iced` and `tray-icon` are excluded:

```toml
[dependencies]
qati = { git = "https://github.com/P34SANT/Qati", default-features = false }
tokio = { version = "1", features = ["full"] }
```

#### 1. Dial outbound TCP sockets across all adapters (no Admin / no Wintun needed)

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

    // Opens a TCP stream on the best adapter right now and updates
    // live throughput & congestion metrics automatically as bytes flow.
    let mut conn = engine.dial_tcp("speed.cloudflare.com", 80).await?;
    println!("Connected via adapter: {}", conn.adapter_name());

    conn.write_all(b"HEAD / HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n")
        .await?;
    let mut buf = Vec::new();
    conn.read_to_end(&mut buf).await?;

    engine.shutdown();
    Ok(())
}
```

#### 2. Or start Qati's embedded SOCKS5 + HTTP proxy inside your app

```rust
use qati::{OutputMode, QatiEngine};

fn start_proxy_engine() -> QatiEngine {
    let engine = QatiEngine::builder()
        .output_mode(OutputMode::ProxyOnly)
        .proxy_port(19080)
        .build();

    engine.start();
    println!("Point HTTP/SOCKS5 clients to {}", engine.proxy_addr()); // 127.0.0.1:19080
    engine
}
```

#### Quick API Reference

| Method | What it does |
| --- | --- |
| `QatiEngine::builder()` | Configures mode, proxy port, whitelist, experimental boosts, and whether config changes save to `qati.toml` (`false` by default). |
| `engine.dial_tcp(host, port)` | Opens a load-balanced `ConnectedStream` (`AsyncRead + AsyncWrite`) over the healthiest adapter without starting VPN or proxy listeners. |
| `engine.dial_addr(addr, sni_host)` | Dials an explicit `SocketAddr` while still allowing per-adapter carrier GeoDNS & CDN edge optimization when `sni_host` is given. |
| `engine.start()` / `stop()` / `shutdown()` | Starts or stops background VPN/proxy servers, or shuts down the engine runtime cleanly. |
| `engine.proxy_addr()` | Returns the active `ip:port` for unified SOCKS5 and HTTP proxying. |
| `engine.snapshot()` / `adapters()` | Returns thread-safe live speeds (`MB/s` / bytes/sec), latencies, active flows, and per-adapter byte counters. |
| `engine.set_adapter_enabled(name, bool)` | Enables or disables a specific network interface at runtime. |
| `engine.set_experimental(cfg)` | Toggles experimental transport boosts at runtime. |

---

### Option B: Run as a Sidecar Proxy for Non-Rust Download Managers

Any download manager (Electron, Python, Go, C#, C++, CLI tools) can launch `qati.exe` in headless proxy mode and send transfers through `127.0.0.1:<port>` (the same port speaks both **SOCKS5** with UDP associate and **HTTP/HTTPS CONNECT**):

```powershell
qati.exe --headless --proxy-only --port 1080
```

Add `--boost` to enable all experimental throughput boosts for that session without modifying saved GUI preferences:

```powershell
qati.exe --headless --proxy-only --port 1080 --boost
```

Example download-manager usage:

```powershell
# curl over SOCKS5 (remote DNS resolution via Qati)
curl --socks5-hostname 127.0.0.1:1080 -O https://example.com/large-file.iso

# aria2c with 16 parallel connections spread across all active adapters
aria2c -x 16 -s 16 --all-proxy="http://127.0.0.1:1080" https://example.com/large-file.iso
```

---

## How It Works Under the Hood (Engineering Details)

- **True L3 Socket Pinning (`IP_UNICAST_IF`):** Windows normally routes every socket through whichever NIC has the lowest routing metric. Qati discovers active IPv4 adapters via `GetAdaptersAddresses`, skips virtual/TUN loops, binds local sockets to each adapter's interface IP, and pins `IP_UNICAST_IF` so outbound packets physically exit the chosen link.
- **Wintun Layer-3 TUN + `ipstack`:** In VPN modes, Qati spins up a WireGuard `wintun` interface, installs default routes (`0.0.0.0/1` and `128.0.0.0/1`) plus adapter-specific bypass routes (`/32` / gateway routes) so pinned traffic never loops back into TUN, and terminates user-space TCP/UDP flows via `ipstack`.
- **Dual-Stack Windows 11 Process Attribution:** Intercepted sockets are matched to owning executables using both `MIB_TCPTABLE_OWNER_PID` / `MIB_TCP6TABLE_OWNER_PID` and UDP equivalents so dual-stack Windows 11 clients (such as Steam and Chromium) cannot leak past the per-app whitelist. DNS `AAAA` queries inside Combined flows return clean empty `NOERROR` responses to keep traffic on pin-controlled IPv4 adapters.
- **Anti-Bufferbloat Multi-WAN Scheduling:** Tracks live BtlBw (windowed max delivery rate), RTprop (min RTT), active vs. bulk (`>= 64 KB`) connection headroom, and continuous `1.5 s` CONGA-style queue-pressure probing per adapter. Supports **BBR-Headroom** (default equal-drain headroom model), **D-UCB1** (discounting multi-armed bandit throughput exploration), and **Byte-Deficit** scheduling.
- **Stabilized 3-Second Speed Meter:** Computes throughput using a 3-second (`12 x 250 ms`) sliding ring buffer blended with asymmetric EMA smoothing (`alpha_up = 0.55`, `alpha_down = 0.28`) so live readouts do not flicker wildly on cellular burst jitter.
- **Transparent HTTP Range-Splitting:** Detects splittable `HTTP/1.x` `GET` downloads supporting `Accept-Ranges: bytes` (`>= 2 MB`) and dynamically fans remaining chunks out across multiple adapters with an out-of-order reassembly buffer.
- **Carrier GeoDNS + Experimental Operator Boosts (Opt-In):**
  - *Turbo Chunking + Slow-Chunk Killer:* Drops chunk size to `256 KB`, scales worker concurrency up to `4x` enabled adapters (capped at 12 workers / 20 in-flight chunks), and aborts straggler chunks after `1.5 s` if they fall below `max(adapter_rx / 4, 120 KB/s)` for instant retry on a faster adapter.
  - *Per-Operator CDN Edge Scoring:* Extracts every `A` record returned by carrier DNS, explores unmeasured CDN IPs, and maintains per-`(if_index, edge_ip)` EWMA throughput scores.
  - *Parallel DNS Racing:* Races each adapter's ISP DNS servers against `1.1.1.1` and `8.8.8.8` concurrently over `if_index`-pinned UDP/53 sockets.
  - *TLS ClientHello Split:* Splits initial port-443 `ClientHello` records into 3 bytes + `1 ms` flush + remainder to mitigate SNI inspection throttling.

---

## License

MIT — see [LICENSE](LICENSE).
