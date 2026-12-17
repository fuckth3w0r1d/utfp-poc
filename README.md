# UFTP uftpd unauthenticated remote heap out-of-bounds write (CVE-2026-154878)

Chinese report: [docs/REPORT_ZH.md](docs/REPORT_ZH.md) · English report: [docs/REPORT_EN.md](docs/REPORT_EN.md)

## Overview

The receiving daemon `uftpd` of UFTP (uftp-multicast) by Dennis Bush uses the 16-bit `section` field of a DONE packet directly as an index into `section_done[]` without comparing it with the number of sections declared in FILEINFO. A few unauthenticated UDP packets trigger a heap out-of-bounds write that aborts the daemon (denial of service) in UFTP 4.10.0–4.10.2 and 5.0.0–5.0.4, fixed in 4.10.3 and 5.0.5.

## Layout

```text
.
├── README.md
├── docs/
│   ├── REPORT_ZH.md          Chinese report
│   └── REPORT_EN.md          English report
├── img/
│   └── run.png               screenshot of a successful run
└── poc/
    ├── Dockerfile            target image
    ├── Dockerfile.attacker   attacker image
    ├── docker-compose.yml    two-container setup
    ├── target-init.sh        starts uftpd
    ├── run.sh                one-command reproduction
    └── exp/
        └── exp.py            exploit
```

## Reproduction

Docker and Docker Compose are the only host requirements. From the repository root:

```sh
sh poc/run.sh
```

The script builds and starts both containers, runs the exploit (default `section=4096`), then prints the `uftpd` state and the last log lines. A successful run shows the daemon aborted with the log ending in `double free or corruption (!prev)`. Set `SECTION` to use another `section` value. The exploit also runs standalone against any reachable `uftpd`:

```sh
python3 poc/exp/exp.py <host> 1044 --section 4096
```

![](img/run.png)
