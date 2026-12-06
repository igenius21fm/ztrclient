# ZTR Proxy

A local proxy that sends the traffic of anything pointed at it through one of
your ZTRelay routes, with a window to run it and watch what it does. One port
speaks both an HTTP proxy and SOCKS5, so browsers, `curl`, `ssh` and most other
programs can use it.

```bash
ztr_proxy                    # opens the window; the terminal comes straight back
ztr_proxy --foreground       # stay attached to the terminal and show errors live
ztr_proxy --route NAME.ztr   # open it with that route (a file in routes/) chosen
ztr_proxy --start            # start the proxy as soon as the window opens
ztr_proxy --cli --config-file NAME.ztr   # no window: run the proxy in this terminal
```

Run it as `plugins/ztr_proxy/ztr_proxy` from the client folder, or let the
installer's `--with-proxy` put it on your `PATH` and add **ZTR Proxy** to your
applications menu (`ZTR Proxy.app` in `~/Applications` on a Mac).

## Using it

Start the proxy from the window (or with `--cli`), then point a program at the
address it shows. By default that is `10.10.15.10` when this computer has that
address (the one `--with-local-ip` sets up) and `127.0.0.1` otherwise, port
`8095`.

```bash
curl -x http://10.10.15.10:8095 https://example.com/
curl --socks5-hostname 10.10.15.10:8095 https://example.com/
```

Use `socks5h://` (curl: `--socks5-hostname`) so the proxy looks the name up for
you. With plain `socks5` your computer looks it up first, outside the tunnel.

The proxy listens on this computer only, because it carries your route's
credentials. `--host` and `--port` change where.

**What passes through.** Plain HTTP is fully proxied: redirects reach your
program instead of being followed, and cookies pass straight through and are
never kept. HTTPS (`CONNECT`) and SOCKS5 are a blind byte relay — the TLS
session runs between your program and the site, and the proxy never sees
inside it. It can't inspect or alter that traffic.

**HTTP is upgraded to HTTPS.** A plain `http://` request would cross the exit
hop in the clear, so by default the proxy fetches the `https://` version of it
over the tunnel and hands your program the real response — any client, `curl`
included, gets the page, and nothing leaves the exit unencrypted. A site with
no HTTPS won't load while this is on; turn it off in **Settings → Security →
Upgrade HTTP to HTTPS** for such a site, and the window then marks each
connection that went out in the clear.

**Sealed tunnels.** On by default. Everything between this computer and your
exit hop is encrypted, in both directions, including plain HTTP and the start
of every HTTPS connection, so the entry and middle hops see only ciphertext:
not the site's name, not its certificate, not the page. Without it, a site
that speaks TLS 1.2 sends its certificate across the hops in the clear, so the
hops before the exit, and anyone watching your connection to the entry hop,
can read which site it is; TLS 1.3 encrypts the certificate itself. It ends at
the exit hop: the exit still reaches the site for you, so it knows which one
and can read whatever the site's own TLS doesn't cover. The keys are agreed
under RSA, so there is no forward secrecy and it is not post-quantum. Small
exchanges are usually faster sealed; large downloads can be slower on a small
computer such as a Raspberry Pi.

Turn it off in **Settings → Sealed tunnels** or with `--no-encrypt`; the window
then warns you and the status line says *not sealed*. Through an ISF it is not
used, because that connection is already encrypted to your ISF. A padlock after
the status shows that tunnels are sealed: click it, the *not sealed* marker, or
**How it works** in Settings for an explanation of what the hops can see on
TLS 1.3 and TLS 1.2 sites, where the protection stops, and its effect on speed.

## What you need

- A route file in `routes/`.
- Python 3.12 or newer with `pycryptodome`. The launcher uses the installer's
  Python environment, or any Python that qualifies; set `ZTR_VENV_DIR` if you
  keep that environment elsewhere.
- For the window: Python's Tk 8.6 or newer (Linux: `sudo apt install
  python3-tk`; macOS: `brew install python-tk@3.13`). `ztr_proxy --cli` needs
  nothing more than the rest of the client.

The proxy opens its own tunnels from the route file. It does not use the
tunnel service the other wrappers rely on.

## The window

- **Status and title.** The status pill shows `Running · host:port`, with a
  padlock when tunnels are sealed. The window title shows the same address and
  the state (Running, Starting or Stopped), so the taskbar tells you at a glance.
- **Overview, Connections and Hosts** show each connection as it opens and
  closes, how long its tunnel took to set up, the bytes each way and the hosts
  you use most. A route card shows the chain of hops with the direct round-trip
  time to each. A host can be marked **Keep ready**, so its first connection
  starts at once. Every connection also shows the **device** that made it, by
  its network address, with the computer the proxy runs on named as such. The
  Connections filter finds a device by address, and selecting a host on the
  Hosts tab lists the devices that used it and how much each sent and received.
  For a device on the same network as the proxy's computer, the hardware (MAC)
  address is shown too, read from the system's neighbour table without sending
  anything; many phones and laptops use a private, per-network address, which
  the details point out. Devices behind a router that rewrites addresses appear
  as the router, with no MAC of their own.
- **Browser** gives the proxy address with copy buttons, a connection test, and
  **Open *browser* through ZTR**. It lists the browsers it finds — Firefox,
  Chromium, Chrome, Brave, Edge and Vivaldi, including Snap and Flatpak
  installs on Linux and the apps in `/Applications` on a Mac — and opens the one
  you pick in a separate profile with the proxy set. Two options apply to that
  browser: quieting its own background connections (updates, telemetry and sync
  checks each open a tunnel of their own), and blocking WebRTC, which can
  reveal your real address to a website. For Firefox the page can also add the
  proxy settings to a profile you already use, and remove them again.
- **Blocklist and Alerts.** A blocked host is refused before any tunnel is
  opened. Patterns are `example.com` (that name and everything under it),
  `example.com:8443`, an address, or a CIDR range; lists in hosts-file or
  adblock format can be imported. The alert list names hosts you want to hear
  about without blocking them. Detection rules flag regular beaconing, far
  more data sent than received, bursts of random-looking names, remote-access
  ports, direct-to-address connections and repeated failures; every alert shows
  the evidence behind it and the devices whose connections caused it, and a
  host you recognise can be marked trusted.
- **Rules** say what to do when a host name contains some text: block it, alert
  you, or trust it. `tracker` matches `ad-tracker.net` and `tracker.example.com`;
  the text needs at least three characters. As you type, the page shows which
  of the hosts seen so far the rule would have matched. A rule can also match a
  name and everything under it, or an address or range, like the Blocklist
  entries. Everything on the Blocklist, Alert list and Trusted tabs is listed on
  this page too, and if several rules match, Block wins. In the entry boxes the
  same rule is written `contains:tracker`.
- **Route names show the country.** If a route's `.ztr` has an `exit_country`
  (newer downloads do), the route list reads `US  ·  route.ztr` and the exit hop
  on the route card is labelled `Exit · US`.
- **Hide names** (the button in the top bar) shows host names and addresses
  abbreviated everywhere in the window, like `w•••.e•••.com` and
  `203.•••.•••.•••`, so a screen share or a photo of the screen doesn't show what
  you visit. It changes only what is displayed: filters and the Copy buttons
  still use the real names, and traffic is untouched.
- **Sniffer** watches the traffic between this computer and your route's hops —
  the tunnel itself — on the wire, scoped to ZTR traffic (the control port and
  the data lanes, nothing else on the machine). Each flow shows its hop, lane,
  direction, bytes and timing; select one and **Inspect payload** opens its
  on-the-wire bytes as hex, UTF-8, text or just the printable strings, with a
  per-segment entropy read that tells ciphertext from plaintext at a glance. A
  data lane whose body isn't encrypted is flagged, so a leak stands out. Save a
  flow — or the whole capture — as a pcap, hex dump or raw bytes, or **Open in
  Wireshark**. Capturing packets needs privilege: run as root, or grant the
  Python binary `cap_net_raw` once (the tab shows the exact `setcap` command).
  Without it the tab says so and the rest of the proxy is untouched. It needs
  `scapy` (`pip install scapy`); nothing here sends a packet or changes what the
  proxy does — it only reads.
- **Log** shows what the proxy is doing, as it happens.

## Command-line options

`ztr_proxy --cli --help` lists them all:

| Option | What it does |
|---|---|
| `--config-file NAME.ztr` | the route to use (a file in `routes/`) |
| `--host`, `--port` | the address and port to listen on |
| `--no-encrypt` | don't encrypt to the exit hop (sealed tunnels are on by default; `--encrypt` is accepted and does nothing extra; not used with `--isf`) |
| `--keep-ready HOST[:PORT]` | keep a ready tunnel to this host at all times (repeatable; port defaults to 443) |
| `--no-warm-pool` | don't prepare tunnels ahead of time |
| `--warm-max-age SECONDS` | how long a ready tunnel may wait unused (default 150) |
| `--warm-min-uses N` | prepare a tunnel for a host once it has been asked for N times within a minute (default 2) |
| `--idle-timeout SECONDS` | close a connection that has sent nothing, either way, for this many seconds (0 = never, the default; otherwise at least 10) |
| `--with-timing-defense` | turn on the hops' own jitter and decoy traffic for every tunnel this proxy opens |

Browsers keep a connection open for a while after you close the page that
used it, and each one holds a tunnel through your route until it is closed. With
`--idle-timeout` (or **Settings → Close idle connections after**) the proxy closes a
connection that has been quiet for that long; the browser just opens a new one
when it needs it. It is off by default, because anything that sits quiet on
purpose — an ssh session, a chat page — would be cut too. The Connections tab
shows how long each connection has been idle, and **Close idle** closes every
connection that has been quiet for 30 seconds.

Setting up a tunnel takes a moment, so after a host has been used the proxy
prepares a spare one in the background. The next connection to that host then
starts straight away.

## Where things live

Settings, the blocklist and the alerts are in `~/.config/ztr_proxy/`
(`ZTR_PROXY_HOME` moves them). While it runs from the launcher, the log is at
`~/.local/state/ztr/proxy.log`.

## Files

- `ztr_proxy` — the launcher.
- `ztr_proxy.py` — the proxy itself.
- `ztr_proxy_gui.py` — the window.
- `ztr_proxy_guard.py` — the blocklist, alert list and detection rules.
- `ztr_proxy_sniff.py` — the Sniffer's ZTR-traffic capture (Scapy).
