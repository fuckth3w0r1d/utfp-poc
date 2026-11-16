# uftp (uftpd) unauthenticated remote heap out-of-bounds write leading to denial of service

## Summary

`uftpd` is the receiving side of UFTP. It uses the 16-bit `section` field of a packet
directly as an index into `section_done[]`, an array allocated from the file size declared
in FILEINFO, and nothing compares the index against that size. One DONE packet makes the
daemon write past the allocation on the heap, and the corrupted metadata aborts the
process. The daemon runs as `root` under its systemd unit, listens on UDP 1044 and requires
no authentication.

| Item | Value |
| --- | --- |
| Component | `uftpd`, Debian package `uftp` |
| Versions | upstream 4.10.2 – 5.0.3; Debian 12 / 13 and Ubuntu 24.04 / 26.04 packages |
| Authentication | none |
| Entry point | five UDP packets, default port 1044, socket bound to 0.0.0.0 |
| Class | CWE-787 out-of-bounds write |
| Process privilege | `root` (`/lib/systemd/system/uftp.service` sets no User) |

## Affected versions

The defect is in upstream source, not in any distribution's packaging. The out-of-bounds
access in `get_naks()` and `file_done()` is present from 4.10.2 through 5.0.3, and 5.0.3 is
the newest release, so it is not fixed. Every distribution package built from that code is
affected; these are the ones checked directly:

| Distribution | Package |
| --- | --- |
| Debian 12 bookworm | `uftp 4.10.2-1.1+b2` |
| Debian 13 trixie | `uftp 4.10.2-1.1+b4` |
| Debian forky / sid | `uftp 5.0.3-0.1` |
| Ubuntu 24.04 LTS | `uftp 4.10.2-1.1build4` |
| Ubuntu 26.04 LTS | `uftp 4.10.2-1.1build5` |

Fedora, openSUSE, Alpine and any other distribution packaging uftp build from the same
code. The reproduction environment in this repository uses the Debian 13 package; the
trigger and the abort were both verified against it.

Installing `uftp` leaves `uftpd` running under systemd with the default arguments
`-L /var/log/uftp.log -D /tmp -t`, listening on UDP 1044. The daemon handles multicast as
its normal mode and also accepts unicast, so it is reachable from any address that can
route to the port.

## Root cause

Line numbers are given for both 4.10.2 and 5.0.3. The code is identical; the newer release
is shifted by a few lines.

### The allocation size comes from the packet

`handle_fileinfo()` in `client_fileinfo.c` computes `blocks` and `sections` from the file
size declared in FILEINFO, then allocates both arrays from those values:

```c
/* client_fileinfo.c:400-401 (4.10.2), 408-409 (5.0.3) */
group->fileinfo.naklist = safe_calloc(group->fileinfo.blocks, 1);
group->fileinfo.section_done = safe_calloc(group->fileinfo.sections, 1);
```

For a declared 2 KB file, `blocks = 2` and `sections = 1`.

### The index also comes from the packet, and is never compared

`get_naks()` in `client_transfer.c` writes through the `section` value straight from the
packet:

```c
/* get_naks(), client_transfer.c:896 (4.10.2), 897 (5.0.3) */
group->fileinfo.section_done[section] = 1;
```

`section` is a 16-bit field, so it reaches 65535, and nothing compares it against
`sections`. The write lands wherever `section` points, past the end of the allocation.

### From the packet to the write

`handle_done()` stores the packet's `section` in `nak_section_last`:

```c
/* handle_done(), client_transfer.c:973 (4.10.2), 974 (5.0.3) */
group->fileinfo.nak_section_last = section + 1;
```

`client_loop.c` uses that as the loop bound:

```c
/* client_loop.c:120 (4.10.2), 130 (5.0.3) */
for (section = group->fileinfo.nak_section_first;
        section < group->fileinfo.nak_section_last; section++) {
    nak_count = get_naks(group, section, &naks);
```

The loop calls `get_naks()` with every value from 0 to `nak_section_last - 1`. Everything
past the declared count lands outside the allocation. The write corrupts the glibc chunk
header, so the process receives SIGABRT at the next `free()`.

## Exploit analysis

Five unauthenticated UDP packets are enough:

1. ANNOUNCE, declaring the block size
2. REG_CONF, completing registration
3. FILEINFO, declaring a 2 KB file so that `sections == 1`
4. one in-range FILESEG
5. DONE carrying any `section` at or above `sections`

The fifth packet puts `section` into `nak_section_last`, the main loop then calls
`get_naks()` with that value as the bound, and `section_done[section] = 1` writes past the
allocation.

The written value is the single byte `0x01` at an offset chosen by `section`. The write
walks every byte from the start of `section_done` up to `section`, and once it reaches the
glibc chunk header it overwrites the size field. The process receives SIGABRT at the next
`free()`.

`section=4096` aborts the daemon after one trigger and the log ends with
`double free or corruption (!prev)`; `section=1` stays inside the same chunk and the
daemon survives; `section=2` already touches the header.

## Remediation

Bound-check `section` before `get_naks()` uses it:

```c
if (section >= group->fileinfo.sections) {
    glog2(group, "Rejecting: section %d out of range", section);
    return 0;
}
```

and apply the same limit in `handle_done()` before assigning `nak_section_last`.
