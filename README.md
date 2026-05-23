# 🔍 Port Scanner

A fast, multithreaded TCP port scanner built in Python for cybersecurity practice and learning.
No external libraries required — uses Python's standard library only.

```
 ██████╗  ██████╗ ██████╗ ████████╗    ███████╗ ██████╗ █████╗ ███╗   ██╗
 ██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝    ██╔════╝██╔════╝██╔══██╗████╗  ██║
 ██████╔╝██║   ██║██████╔╝   ██║       ███████╗██║     ███████║██╔██╗ ██║
 ██╔═══╝ ██║   ██║██╔══██╗   ██║       ╚════██║██║     ██╔══██║██║╚██╗██║
 ██║     ╚██████╔╝██║  ██║   ██║       ███████║╚██████╗██║  ██║██║ ╚████║
 ╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝       ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
```

---

## ✨ Features

- ⚡ **Multithreaded** — up to 500+ threads for fast scanning
- 🎯 **TCP Connect Scan** — reliable full handshake method
- 🏷️ **Banner Grabbing** — captures service version strings
- 🗺️ **Service Detection** — maps 40+ well-known port numbers to service names
- 💾 **Save Results** — export scan output to a text file
- 🎨 **Colored Output** — clean, readable terminal display

---

## 📋 Requirements

- Python 3.9+
- No external packages needed

---

## 🚀 Usage

```bash
python3 port_scanner.py <target> [options]
```

### Examples

```bash
# Scan default range (ports 1–1024)
python3 port_scanner.py 192.168.1.1

# Scan specific ports
python3 port_scanner.py 192.168.1.1 -p 22,80,443,8080

# Full scan with 500 threads, save to file
python3 port_scanner.py 192.168.1.1 -p 1-65535 -t 500 -o results.txt

# Fast scan, no banner grabbing
python3 port_scanner.py 192.168.1.1 --no-banner --timeout 0.5

# Scan a hostname
python3 port_scanner.py example.com -p 80,443
```

---

## ⚙️ Options

| Flag | Default | Description |
|------|---------|-------------|
| `target` | — | IP address or hostname to scan |
| `-p`, `--ports` | `1-1024` | Port range or comma-separated list |
| `-t`, `--threads` | `100` | Number of concurrent threads |
| `--timeout` | `1.0` | Connection timeout in seconds |
| `--no-banner` | off | Skip banner grabbing |
| `-o`, `--output` | — | Save results to a text file |

### Port format examples
```
-p 80              # single port
-p 80,443,8080     # comma list
-p 1-1024          # range
-p 22,80,100-200   # mixed
-p 1-65535         # full scan
```

---

## 📁 Project Structure

```
Port-Scanner/
├── port_scanner.py   # Main scanner script
├── README.md         # This file
├── LICENSE           # MIT License
└── .gitignore        # Git ignore rules
```

---

## 🛠️ How It Works

1. **Resolves** the target hostname to an IP address
2. **Builds** a queue of ports to scan
3. **Spawns threads** that each pull ports from the queue
4. Each thread attempts a **TCP connect** (`connect_ex`) to the port
5. On success, optionally **grabs a banner** by sending a probe and reading the response
6. Results are printed live and optionally saved to a file

---

## 🔒 Legal Disclaimer

> ⚠️ **This tool is for educational and authorized testing purposes only.**
> Only scan hosts and networks you own or have **explicit written permission** to test.
> Unauthorized port scanning may be illegal in your jurisdiction.
> The author is not responsible for any misuse of this tool.

---

## 📚 What I Learned / Concepts Covered

- TCP/IP networking and the connection handshake
- Socket programming in Python
- Multithreading with `threading` and `Queue`
- Banner grabbing and service fingerprinting
- Argparse for CLI tools
- ANSI escape codes for terminal colors

---

## 🗺️ Roadmap / Future Ideas

- [ ] UDP port scanning
- [ ] CIDR subnet scanning (e.g. `192.168.1.0/24`)
- [ ] OS fingerprinting via TTL analysis
- [ ] JSON output format
- [ ] CVE lookup by service/version
- [ ] SYN stealth scan (requires root + scapy)

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 👤 Author

**Murad-Jaan** — [github.com/Murad-Jaan](https://github.com/Murad-Jaan)
