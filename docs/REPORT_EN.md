# UFTP uftpd unauthenticated remote heap out-of-bounds write leading to denial of service (CVE-2026-154878)

## Overview

`uftpd` is the receiving daemon of UFTP (uftp-multicast). It uses the 16-bit `section` field of a DONE packet directly as an index into `section_done[]`, an array allocated from the file size declared in FILEINFO, and never compares the index with the allocated number of sections. A few unauthenticated UDP packets trigger a heap out-of-bounds write that corrupts heap metadata and aborts the daemon at the next `free()`.

## Affected Versions

UFTP 4.10.0 through 4.10.2 and 5.0.0 through 5.0.4 are affected; the vendor fixed the issue in 4.10.3 and 5.0.5. This repository reproduces the vulnerability on UFTP 4.10.2.

## Root Cause

Line numbers refer to UFTP 4.10.2.

`read_fileinfo()` computes `blocks` and `sections` from the file size declared in FILEINFO, and `handle_fileinfo_regular()` allocates `naklist` and `section_done` from them (`client_fileinfo.c:400-401`):

```c
group->fileinfo.naklist = safe_calloc(group->fileinfo.blocks, 1);
group->fileinfo.section_done = safe_calloc(group->fileinfo.sections, 1);
```

For a declared 2 KB file, `blocks = 2` and `sections = 1`. `get_naks()` indexes the array with the `section` value supplied by the packet and never checks it against `sections`; when the section has no blocks to request, it writes at `client_transfer.c:896`:

```c
if (numnaks == 0) {
    group->fileinfo.section_done[section] = 1;
}
```

`section` comes from the DONE packet. `handle_done()` uses it directly as the upper bound of the NAK scan (`client_transfer.c:973`):

```c
group->fileinfo.nak_section_last = section + 1;
```

The main loop at `client_loop.c:116-120` calls `get_naks()` for each section from `nak_section_first` up to that bound:

```c
for (section = group->fileinfo.nak_section_first;
        section < group->fileinfo.nak_section_last; section++) {
    nak_count = get_naks(group, section, &naks);
```

A section number beyond the declared count reaches `section_done[section] = 1` and writes past the heap allocation. The root cause is that FILEINFO controls the allocation size while DONE controls the index, and the write is performed without comparing the two.

## Exploitation Analysis

The exploit sends six unauthenticated UDP packets:

1. ANNOUNCE as a probe; `uftpd` answers with REGISTER, from which the attacker reads the daemon UID.
2. ANNOUNCE, declaring a block size of 1024 bytes.
3. REG_CONF, registering with that UID.
4. FILEINFO, declaring a 2 KB file so that `blocks = 2` and `sections = 1`.
5. One in-range FILESEG.
6. DONE with a `section` beyond `sections`; the PoC uses 4096 by default.

The sixth packet stores `section` in `nak_section_last`, and the main loop calls `get_naks()` for each section from `nak_section_first` up to that bound, so the out-of-bounds accesses march along the heap. Every write stores `0x01`. Once glibc heap metadata such as a chunk header is overwritten, the daemon receives SIGABRT at the next `free()`. With `section=4096` a single trigger aborts the daemon and the log ends with `double free or corruption (!prev)`.

## Remediation

The vendor fixed the issue in UFTP 4.10.3 and 5.0.5; upgrade to the fixed release of the affected branch. The fix adds a `section >= group->fileinfo.sections` check at the entry of `get_naks()` and rejects out-of-range `section` values in `handle_done()`, so crafted values no longer reach the NAK scan and array access. If an immediate upgrade is not possible, allow only trusted senders to reach UDP port 1044 through the firewall.
