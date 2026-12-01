# netrecon

A small port scanner and packet sniffer written in Python to learn how TCP/IP works under the hood. It includes:

- **Connect scan**: threaded TCP scanning with banner grabbing (no root needed)
- **SYN scan**: half-open scanning with Scapy
- **Sniffer**: captures packets and decodes the Ethernet, IPv4, TCP and UDP headers with hand-written `struct` parsers

> ⚠️ **Ethics:** only scan machines you own or have written permission to test, such as your own VMs or `scanme.nmap.org`. Unauthorised scanning can break the law, including Singapore's Computer Misuse Act.

## Quick start

```bash
git clone https://github.com/ayeitsjonny/netrecon.git
cd netrecon
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m netrecon scan scanme.nmap.org -p 1-1024 -b
sudo python -m netrecon syn scanme.nmap.org -p top
sudo python -m netrecon sniff --proto tcp --port 443 -c 20
```

Example output:

```
[*] Scanning scanme.nmap.org (1024 ports, connect scan)
PORT    STATE     SERVICE       BANNER
22/tcp  open      ssh           SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
80/tcp  open      http          HTTP/1.1 200 OK
[*] Done in 4.12s
```

## How it works

### Connect scan vs SYN scan

```mermaid
sequenceDiagram
    participant S as Scanner
    participant T as Target
    Note over S,T: Connect scan (full handshake)
    S->>T: SYN
    T->>S: SYN/ACK (open) or RST (closed)
    S->>T: ACK (connection made, then closed)
    Note over S,T: SYN scan (half-open)
    S->>T: SYN
    T->>S: SYN/ACK
    S->>T: RST (never completes, so it's quieter)
```

| Reply to our SYN        | State    |
|-------------------------|----------|
| SYN/ACK                 | open     |
| RST                     | closed   |
| nothing / ICMP error    | filtered |

### How a packet is laid out

```mermaid
flowchart LR
    A["Ethernet<br/>14 bytes<br/>dst MAC, src MAC, type"] --> B["IPv4<br/>20+ bytes<br/>TTL, protocol, src IP, dst IP"]
    B --> C["TCP 20+ bytes<br/>ports, seq, ack, flags<br/>or UDP 8 bytes"]
    C --> D[Payload]
```

See [`netrecon/packets.py`](netrecon/packets.py): each parser documents where its fields sit in the raw bytes.

## Project layout

```
netrecon/
  ports.py     parse "1-1024,8080" style port specs
  scanner.py   threaded connect scan + banner grabbing
  synscan.py   SYN scan (Scapy)
  packets.py   Ethernet/IPv4/TCP/UDP header parsers (stdlib only)
  sniffer.py   raw-socket (Linux) or Scapy capture -> our parsers
  cli.py       argparse front end
tests/         pytest suite (uses localhost and hand-built packets only)
```

## Tests

```bash
python -m pytest -v
```

## Ideas to extend

- UDP scanning (reading ICMP port-unreachable replies)
- OS fingerprinting from TTL and TCP window size
- Writing captures to a `.pcap` file you can open in Wireshark

## License

MIT
