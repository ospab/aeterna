// SPDX-License-Identifier: AGPL-3.0-only
//! Surf document fetcher and built-in sovereign protocol handlers (`no_std + alloc`).

use alloc::format;
use alloc::string::String;

use crate::url::Url;

/// Fetched document response.
pub struct DocumentResponse {
    pub url: Url,
    pub title: String,
    pub html: String,
    pub status: u16,
}

pub struct DocumentFetcher;

impl DocumentFetcher {
    /// Fetch document content from URL.
    pub fn fetch(url: &Url) -> DocumentResponse {
        match url.scheme.as_str() {
            "about" => Self::fetch_about(url),
            "doc" => Self::fetch_doc(url),
            "file" => Self::fetch_file(url),
            "http" | "https" => Self::fetch_http(url),
            _ => DocumentResponse {
                url: url.clone(),
                title: String::from("Unsupported Protocol"),
                html: format!(
                    "<h1>Protocol Not Supported</h1><p>Surf currently does not support the scheme: <b>{}</b>.</p>",
                    url.scheme
                ),
                status: 400,
            },
        }
    }

    fn fetch_about(url: &Url) -> DocumentResponse {
        let page = url.path.trim_start_matches('/');
        match page {
            "home" | "" => {
                let html = String::from(r#"
                    <h1>Surf Sovereign Browser</h1>
                    <p>Welcome to <b>Surf</b> — the high-performance, native documentation and web browser designed exclusively for <i>ospab.os (AETERNA microkernel)</i>.</p>
                    
                    <hr/>
                    
                    <h2>Quick Launch Bookmarks</h2>
                    <ul>
                        <li><a href="doc://architecture">System Architecture</a> — Microkernel capabilities, ring 0/3 isolation, IPC.</li>
                        <li><a href="doc://kernel">Kernel Subsystems</a> — Scheduler, paging, hardware, and SMP drivers.</li>
                        <li><a href="doc://shortcuts">Desktop Shortcuts</a> — Spatial window navigation and Aet key gestures.</li>
                        <li><a href="doc://networking">Networking & OSTP</a> — Sovereign network stack and secure transport.</li>
                        <li><a href="about:surf">About Surf</a> — Browser engine specifications and architecture.</li>
                    </ul>

                    <hr/>

                    <h2>Engine Highlights</h2>
                    <blockquote>
                        <b>Pure Rust & Native UI:</b> Surf runs directly on the <code>oos-ui</code> software toolkit with sub-millisecond layout, zero C++ bloat, and memory-safe DOM parsing.
                    </blockquote>
                "#);
                DocumentResponse {
                    url: url.clone(),
                    title: String::from("Surf - Home"),
                    html,
                    status: 200,
                }
            }
            "surf" | "about" => {
                let html = String::from(r#"
                    <h1>About Surf</h1>
                    <p><b>Surf 1.0</b> is the sovereign browser and documentation system for ospab.os.</p>
                    
                    <h2>Architecture Overview</h2>
                    <table>
                        <tr><th>Component</th><th>Implementation</th><th>Status</th></tr>
                        <tr><td>HTML Engine</td><td>Fault-tolerant state-machine tokenizer & DOM</td><td>Active</td></tr>
                        <tr><td>CSS Styler</td><td>User-Agent default stylesheet & inline rules</td><td>Active</td></tr>
                        <tr><td>Layout Engine</td><td>Flow & Box model mapped to oos-ui</td><td>Active</td></tr>
                        <tr><td>Font System</td><td>Inter + JetBrains Mono via fontdue</td><td>Active</td></tr>
                        <tr><td>Network</td><td>TCP/IP, TLS 1.3, OSTP & local VFS</td><td>Active</td></tr>
                    </table>

                    <h2>Philosophy</h2>
                    <p>Unlike monolithic browsers (Chromium / Gecko) requiring 35+ million lines of legacy C++ and full POSIX emulation, Surf is vertically integrated into the AETERNA microkernel and <code>oos-ui</code> for maximum speed, security, and elegance.</p>
                "#);
                DocumentResponse {
                    url: url.clone(),
                    title: String::from("About Surf"),
                    html,
                    status: 200,
                }
            }
            other => DocumentResponse {
                url: url.clone(),
                title: String::from("Not Found"),
                html: format!("<h1>404 Not Found</h1><p>No internal page named <b>about:{}</b>.</p>", other),
                status: 404,
            },
        }
    }

    fn fetch_doc(url: &Url) -> DocumentResponse {
        let topic = url.path.trim_start_matches('/');
        match topic {
            "architecture" => DocumentResponse {
                url: url.clone(),
                title: String::from("AETERNA Architecture"),
                html: String::from(r#"
                    <h1>AETERNA Microkernel Architecture</h1>
                    <p>AETERNA decomposes classical monolithic operating system duties into strict capability-gated isolation domains:</p>
                    
                    <h2>Three Tier Isolation</h2>
                    <ol>
                        <li><b>Ring 0 (AETERNA Core):</b> Scheduling, virtual memory management (4-level paging), capability handle tables, synchronous IPC channels, and interrupt routing.</li>
                        <li><b>Ring 3 Userland Servers:</b> Device drivers, AeternaFS file systems, network stack (TCP/UDP/DHCP/DNS/TLS), and console.</li>
                        <li><b>Ring 3 Applications (liboos):</b> Native ELF binaries, graphical apps, CLI utilities, and package manager.</li>
                    </ol>

                    <blockquote>
                        <b>Zero Monolithic Bloat:</b> All process operations require capability tokens. Programs cannot access arbitrary memory or I/O ports without explicit kernel grants.
                    </blockquote>

                    <p><a href="about:home">Back to Home</a></p>
                "#),
                status: 200,
            },
            "kernel" => DocumentResponse {
                url: url.clone(),
                title: String::from("Kernel & Hardware"),
                html: String::from(r#"
                    <h1>Kernel Subsystems & Hardware Support</h1>
                    <p>Overview of current hardware drivers and kernel subsystems in AETERNA:</p>
                    
                    <h2>Supported Hardware</h2>
                    <ul>
                        <li><b>CPU:</b> x86-64 GDT/TSS, IDT, APIC timer, preemptive scheduler, XSAVE/AVX state.</li>
                        <li><b>Memory:</b> Bitmap frame allocator, 4-level paging, per-process address spaces, NX bit, SMEP/SMAP.</li>
                        <li><b>Storage:</b> NVMe, AHCI (SATA), ATA PIO, virtio-blk.</li>
                        <li><b>Networking:</b> Intel e1000, Realtek RTL8139/8169, AMD PCnet, VMware vmxnet3, virtio-net.</li>
                        <li><b>Graphics & Video:</b> UEFI Linear Framebuffer and VMware SVGA II with hardware dirty-rect acceleration.</li>
                        <li><b>Audio:</b> Intel High Definition Audio (HDA), AC97, Ensoniq ES1371/1373.</li>
                    </ul>

                    <p><a href="about:home">Back to Home</a></p>
                "#),
                status: 200,
            },
            "shortcuts" => DocumentResponse {
                url: url.clone(),
                title: String::from("Desktop Shortcuts"),
                html: String::from(r#"
                    <h1>Aet Desktop Shortcuts Guide</h1>
                    <p>Complete keyboard and mouse gestures for the sovereign desktop environment:</p>
                    
                    <h2>Key Bindings</h2>
                    <table>
                        <tr><th>Shortcut</th><th>Action</th></tr>
                        <tr><td>Aet (Tap)</td><td>Toggle Start Menu / Application Launcher</td></tr>
                        <tr><td>Aet + Space / Aet + O</td><td>Toggle Endless 2D Canvas Overview Mode</td></tr>
                        <tr><td>Aet + 1..9</td><td>Launch or focus pinned taskbar applications</td></tr>
                        <tr><td>Aet + Left / Right</td><td>Snap window to Left or Right half of screen</td></tr>
                        <tr><td>Aet + Up</td><td>Maximize window / Restore window size</td></tr>
                        <tr><td>Aet + D</td><td>Show Desktop (minimize all windows)</td></tr>
                        <tr><td>Aet + Q / Alt + F4</td><td>Close active window</td></tr>
                        <tr><td>Aet + S</td><td>Open Quick Settings flyout</td></tr>
                        <tr><td>Aet + C</td><td>Open Calendar & Clock flyout</td></tr>
                        <tr><td>Ctrl + Alt + Arrows</td><td>Spatial navigation across canvas</td></tr>
                    </table>

                    <p><a href="about:home">Back to Home</a></p>
                "#),
                status: 200,
            },
            "networking" => DocumentResponse {
                url: url.clone(),
                title: String::from("Networking & OSTP"),
                html: String::from(r#"
                    <h1>Networking Subsystem & OSTP</h1>
                    <p>The AETERNA network stack implements standard Internet protocols alongside the native <b>OSTP</b> sovereign transport:</p>
                    
                    <h2>Network Capabilities</h2>
                    <ul>
                        <li><b>IPv4:</b> Full routing, subnetting, and ICMP ping diagnostics.</li>
                        <li><b>Transport:</b> High-throughput TCP state machine and UDP datagrams.</li>
                        <li><b>Configuration:</b> Automatic DHCP lease acquisition and DNS resolver.</li>
                        <li><b>Security:</b> Native pure-Rust TLS 1.3 client with modern cipher suites.</li>
                        <li><b>OSTP Protocol:</b> Native peer-to-peer transport with subscription feeds and secure UDP/UoT tunnels.</li>
                    </ul>

                    <p><a href="about:home">Back to Home</a></p>
                "#),
                status: 200,
            },
            _ => DocumentResponse {
                url: url.clone(),
                title: String::from("Documentation Index"),
                html: String::from(r#"
                    <h1>ospab.os Documentation Portal</h1>
                    <ul>
                        <li><a href="doc://architecture">Architecture: Microkernel, rings, capabilities, IPC</a></li>
                        <li><a href="doc://kernel">Kernel: Subsystems, memory, CPU, hardware</a></li>
                        <li><a href="doc://shortcuts">Shortcuts: Complete desktop keyboard control</a></li>
                        <li><a href="doc://networking">Networking: TCP/IP, TLS 1.3, OSTP</a></li>
                    </ul>
                    <p><a href="about:home">Back to Home</a></p>
                "#),
                status: 200,
            },
        }
    }

    fn fetch_file(url: &Url) -> DocumentResponse {
        let path = &url.path;
        #[cfg(feature = "ring3")]
        let content = liboos::fs::read_file(path)
            .map(|data| String::from_utf8_lossy(&data).into_owned());
        #[cfg(not(feature = "ring3"))]
        let content: Option<String> = None;

        if let Some(text) = content {
            let html = if path.ends_with(".html") || path.ends_with(".htm") {
                text
            } else {
                format!("<h1>File: {}</h1><pre>{}</pre>", path, text)
            };
            DocumentResponse {
                url: url.clone(),
                title: format!("File: {}", path),
                html,
                status: 200,
            }
        } else {
            DocumentResponse {
                url: url.clone(),
                title: String::from("File Not Found"),
                html: format!("<h1>404 File Not Found</h1><p>Could not open local file <code>{}</code>.</p><p><a href=\"about:home\">Back to Home</a></p>", path),
                status: 404,
            }
        }
    }

    fn fetch_http(url: &Url) -> DocumentResponse {
        let full_url = url.as_str();
        #[cfg(feature = "ring3")]
        {
            match liboos::ostp::http_get(&full_url, 512 * 1024) {
                Ok(bytes) => {
                    let body = String::from_utf8_lossy(&bytes).into_owned();
                    let title = if let Some(start) = body.find("<title>") {
                        if let Some(end) = body[start + 7..].find("</title>") {
                            String::from(body[start + 7..start + 7 + end].trim())
                        } else {
                            format!("Web: {}", url.host)
                        }
                    } else {
                        format!("Web: {}", url.host)
                    };
                    return DocumentResponse {
                        url: url.clone(),
                        title,
                        html: body,
                        status: 200,
                    };
                }
                Err(e) => {
                    return DocumentResponse {
                        url: url.clone(),
                        title: String::from("Network Error"),
                        html: format!(
                            "<h1>Unable to Load Page</h1><p>Failed to connect to <b>{}</b> (error {}).</p><blockquote>Check your network interface or OSTP tunnel status.</blockquote><p><a href=\"about:home\">Back to Home</a></p>",
                            full_url, e
                        ),
                        status: 502,
                    };
                }
            }
        }
        #[cfg(not(feature = "ring3"))]
        {
            DocumentResponse {
                url: url.clone(),
                title: format!("Web: {}", url.host),
                html: format!("<h1>Web Offline</h1><p>Cannot fetch <code>{}</code> without ring-3 network support.</p><p><a href=\"about:home\">Back to Home</a></p>", full_url),
                status: 503,
            }
        }
    }
}
