# inquisitor

C/libpcap program that performs full duplex ARP poisoning between an FTP client and an FTP server, forwards their traffic through the inquisitor container, and prints filenames in real time.

The environment is started entirely with Docker Compose and Makefile.

## Requirements

- Docker, Docker compose
- A writable `files/` directory in the project root

`files/` is bind-mounted to `/home/data` inside `ftp-server`.

## Instructions and usage

Services:
- inquisitor
- ftp-client
- ftp-server

Network: `172.20.0.0/24`

### Commands

```sh
# Start everything:
make # or `make up`

# or build manually:
gcc main.c -o inquisitor -Wall -Werror -Wextra -lpcap

# Stop everything:
make down

# Clean rebuild
make re
```

### Usage

Get MAC address and ARP tables:
```sh
make arp
```

Run inquisitor from inquisitor container:
```sh
docker exec -it inquisitor sh
./inquisitor 172.20.0.20 <client-mac> 172.20.0.30 <server-mac>
# or run in verbose mode
./inquisitor -v 172.20.0.20 <client-mac> 172.20.0.30 <server-mac>
```

> MAC addresses change when containers are recreated, so always use `make arp` first.

## What it does

- Takes 4 parameters and optional -v
    - <IP-src>
    - <MAC-src>
    - <IP-target>
    - <MAC-target>
- Poisons the FTP client so the server IP maps to the inquisitor MAC.
- Poisons the FTP server so the client IP maps to the inquisitor MAC.
- Forwards intercepted packets to their real destination.
- Prints FTP filenames found in TCP payloads:
    - `STOR filename`: upload, client -> server
    - `RETR filename`: download, server -> client
- `-v` prints all intercepted TCP/FTP traffic, including USER, PASS, PASV, STOR, RETR, and server replies.
- Restores both ARP tables on CTRL+C.

> It works only for Linux platform and with IPv4 addresses.

## Tests

Upload and download files:
```sh
sh send_files.sh
```

`send_files.sh` uses `curl -T` for uploads and `curl -o` for downloads.
`--disable-epsv` is used so passive FTP works reliably in Docker.

Verify files:
```sh
# uploaded files
docker exec ftp-server ls /home/data

# downloaded files
docker exec ftp-client ls /tmp | grep dl_
```

Verify ARP poisoning while inquisitor is running:
```sh
make arp
```

Both `ftp-server` and `ftp-client` should map each other's IP to inquisitor MAC.

After CTRL+C, verify restoration:
```sh
make arp
```

If required, watch client using:
```sh
# docker exec -u 0 ftp-client apk add --no-cache tcpdump
docker exec -u 0 ftp-client tcpdump -ni eth0 arp
```

## FTP notes

FTP uses 2 channels:
    - Control channel: `port 21`, commands such as `USER`, `PASS`, `PASV`, `STOR`, `RETR`
    - Data channel: `port 20` in active mode, or a high numbered temporary port chosen by the server in passive(PASV) mode

> **Note:** FTP normally sends credentials and data unencrypted, unless it’s protected with a secure variant such as FTPS.

## Packet layout

Captured FTP packet:
```text
[Ethernet header 14] [IPv4 header 20-60] [TCP header 20-60] [FTP payload]
```

Ethernet header:
```text
6 bytes destination MAC
6 bytes source MAC
2 bytes Ethertype
```

ARP tables
cat /proc/net/arp

ARP packet:
```text
[Ethernet header 14] [ARP 28]
ARP =   [HT 2] [PT 2] [HL 1] [PL 1] [OP 2]
        [sender MAC 6] [sender IP 4]
        [target MAC 6] [target IP 4]
```

`OP 1` = ARP request, `OP 2` = reply

## Other Notes

Get Docker container's IP address and MACAddress
```sh
  docker inspect \
  -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}, {{.MacAddress}}{{end}}' <container_name_or_id>

  # or

  docker inspect <container_name_or_id> | grep IPAddress | tr -d ' ,"'|sort -u
  docker inspect <container_name_or_id> | grep MacAddress | tr -d ' ,"'|sort -u
```

Blocking: start this job and do not return until its done.
Non-blocking: start this job in the background and return immediately.

TO READ: https://www.linusakesson.net/programming/tty/

## References:
[libpcap](https://www.tcpdump.org/pcap.html)
[pcap man page](https://www.tcpdump.org/manpages/pcap.3pcap.html)
[FTP port explained](https://www.cerberusftp.com/glossary/ftp-port/)
