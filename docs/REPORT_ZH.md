# UFTP uftpd 未认证远程堆越界写导致拒绝服务（CVE-2026-154878）

## 概述

`uftpd` 是 UFTP（uftp-multicast）的接收端守护进程。它把 DONE 报文中的 16 位 `section` 字段直接用作 `section_done[]` 的下标，而该数组按 FILEINFO 声明的文件大小分配，下标从未与分配的节数比较。未认证攻击者发送少量 UDP 报文即可触发堆越界写，破坏堆元数据并使守护进程在下一次 `free()` 时中止。

## 影响版本

受影响版本为 UFTP 4.10.0 至 4.10.2 以及 5.0.0 至 5.0.4；官方已在 4.10.3 和 5.0.5 中修复。本仓库在 UFTP 4.10.2 上实测复现。

## 漏洞根因

以下行号对应 UFTP 4.10.2。

`read_fileinfo()` 按 FILEINFO 声明的文件大小计算 `blocks` 和 `sections`，`handle_fileinfo_regular()` 据此分配 `naklist` 与 `section_done`（`client_fileinfo.c:400-401`）：

```c
group->fileinfo.naklist = safe_calloc(group->fileinfo.blocks, 1);
group->fileinfo.section_done = safe_calloc(group->fileinfo.sections, 1);
```

声明 2 KB 文件时 `blocks = 2`、`sections = 1`。`get_naks()` 直接用报文给出的 `section` 访问数组，没有检查它是否小于 `sections`；当该节没有待重传的块时，代码在 `client_transfer.c:896` 写入：

```c
if (numnaks == 0) {
    group->fileinfo.section_done[section] = 1;
}
```

`section` 由 DONE 报文提供。`handle_done()` 把它直接用作 NAK 扫描上界（`client_transfer.c:973`）：

```c
group->fileinfo.nak_section_last = section + 1;
```

`client_loop.c:116-120` 的主循环以 `nak_section_first` 为起点、该上界为终点逐节调用 `get_naks()`：

```c
for (section = group->fileinfo.nak_section_first;
        section < group->fileinfo.nak_section_last; section++) {
    nak_count = get_naks(group, section, &naks);
```

超出声明节数的下标一路进入 `section_done[section] = 1`，写到堆上分配区之外。根本原因是数组大小由 FILEINFO 决定、下标由 DONE 决定，而写入前没有将两者比较。

## 利用分析

利用共发送六个未认证 UDP 报文：

1. ANNOUNCE，探测用，使 `uftpd` 回复 REGISTER，攻击者从回复中取得守护进程 UID。
2. ANNOUNCE，声明块大小为 1024 字节。
3. REG_CONF，使用取得的 UID 完成注册。
4. FILEINFO，声明 2 KB 文件，使 `blocks = 2`、`sections = 1`。
5. 一个界内 FILESEG。
6. DONE，`section` 取超出 `sections` 的值，PoC 默认 4096。

第 6 个报文把 `section` 存入 `nak_section_last`，主循环随即从 `nak_section_first` 起逐节调用 `get_naks()`，越界访问沿堆向后推进。每次写入的值都是 `0x01`；一旦改写 glibc 堆块头部等元数据，守护进程在下一次 `free()` 时收到 SIGABRT 而中止。实测 `section=4096` 一次触发即中止，日志以 `double free or corruption (!prev)` 结束。

## 修复建议

官方已在 UFTP 4.10.3 和 5.0.5 中修复，升级到对应分支的修复版本即可。修复在 `get_naks()` 入口增加了 `section >= group->fileinfo.sections` 检查，并在 `handle_done()` 中拒绝超出声明节数的 `section`，越界值不再进入 NAK 扫描与数组访问。无法立即升级时，应通过防火墙仅允许可信发送端访问 UDP 1044 端口。
