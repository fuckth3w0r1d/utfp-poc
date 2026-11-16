# uftp (uftpd) unauthenticated remote heap out-of-bounds write leading to denial of service

`uftpd`, the receiving daemon of the UFTP multicast file transfer suite, uses the 16-bit
`section` field of a DONE packet as an index into `section_done[]`. The array is allocated
from the file size declared in FILEINFO, and the index is never compared against that size.
One unauthenticated DONE packet makes the daemon write past the allocation, and the
corrupted glibc chunk header aborts the process at the next `free()`.

The daemon runs as `root` under the shipped systemd unit and listens on UDP port 1044.

| Item | Value |
| --- | --- |
| Affected versions | upstream UFTP 4.10.2 – 5.0.3 (5.0.3 is the newest release, code unchanged); distribution packages built from it, e.g. Debian 12 / 13 and Ubuntu 24.04 / 26.04 |
| Class | CWE-787 out-of-bounds write |
| Entry point | five UDP packets, default port 1044 |
| Authentication | none |

Full analysis: [docs/report.md](docs/report.md) (Chinese), [docs/report-en.md](docs/report-en.md) (English).

## Verify

Docker and Docker Compose are the only requirements on the host.

```sh
sh poc/run.sh
```

The script builds two containers. `target` installs `uftp` from the Debian archive and
starts `uftpd` with the distribution default arguments; `attacker` carries Python and
`exp/exp.py`. It then runs the exploit and prints the result, the daemon state and the
last log lines.

`SECTION` changes the section value used for the trigger:

```sh
SECTION=65535 sh poc/run.sh
```

The exploit also runs standalone against any reachable `uftpd`:

```sh
python3 poc/exp/exp.py <host> 1044 --section 4096
```

![](img/run.png)

## Layout

```
uftp-poc/
├── README.md
├── .gitignore
├── docs/
│   ├── report.md               report, Chinese
│   ├── report-en.md            report, English
│   └── vuldb-description.txt   description text used in the VulDB submission
├── poc/
│   ├── Dockerfile              target image: uftp from the Debian archive
│   ├── Dockerfile.attacker     attacker image: Python and the exploit
│   ├── docker-compose.yml      the two containers
│   ├── target-init.sh          starts uftpd with the Debian default arguments
│   ├── run.sh                  builds, runs the exploit, prints the result
│   └── exp/exp.py              the exploit itself
└── img/
    └── run.png                 screenshot of a successful run
```

## Notes

The upstream homepage

https://uftp-multicast.sourceforge.net/