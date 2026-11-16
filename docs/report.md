# uftp (uftpd) 未认证远程堆越界写导致拒绝服务

## 概述

`uftpd` 是 UFTP 的接收端守护进程。它把报文里的 16 位 `section` 字段直接当作
`section_done[]` 的下标，数组按 FILEINFO 声明的文件尺寸分配，下标与尺寸之间没有比较。
一个 DONE 报文就能让守护进程在堆上越界写入，堆元数据被破坏后进程中止。
守护进程在 systemd 单元下以 `root` 运行，监听 UDP 1044，不需要认证。

| 项 | 内容 |
| --- | --- |
| 组件 | `uftpd`，Debian 包 `uftp` |
| 版本 | 上游 4.10.2 – 5.0.3；Debian 12 / 13、Ubuntu 24.04 / 26.04 的包均受影响 |
| 认证 | 不需要 |
| 入口 | 五个 UDP 报文，默认端口 1044，套接字绑定 0.0.0.0 |
| 类型 | CWE-787 越界写 |
| 进程权限 | `root`（`/lib/systemd/system/uftp.service` 未指定 User） |

## 危害影响版本

问题在上游源码，不在任何发行版的打包过程中。`get_naks()` 与 `file_done()` 里的越界访问
从 4.10.2 到 5.0.3 一直存在，5.0.3 是最新发布版本，仍未修复。所有基于这段代码的发行版包
都受影响，下面几个是抽查确认过的例子：

| 发行版 | 包版本 |
| --- | --- |
| Debian 12 bookworm | `uftp 4.10.2-1.1+b2` |
| Debian 13 trixie | `uftp 4.10.2-1.1+b4` |
| Debian forky / sid | `uftp 5.0.3-0.1` |
| Ubuntu 24.04 LTS | `uftp 4.10.2-1.1build4` |
| Ubuntu 26.04 LTS | `uftp 4.10.2-1.1build5` |

Fedora、openSUSE、Alpine 等其它打包了 uftp 的发行版同样基于这段代码，不在上表中逐一列举。
本仓库的复现环境用的是 Debian 13 的官方包，实际触发与进程中止均在该包上验证。

安装 `uftp` 后 `uftpd` 由 systemd 常驻，默认参数是 `-L /var/log/uftp.log -D /tmp -t`，
监听 UDP 1044。守护进程正常处理组播，同时接受单播，因此能从网络上的任意地址到达。

## 漏洞根因

行号同时给出 4.10.2 与 5.0.3，两个版本的代码相同，只是整体位移了几行。

### 分配尺寸来自报文

`client_fileinfo.c` 的 `handle_fileinfo()` 按 FILEINFO 声明的文件大小算出 `blocks` 与
`sections`，然后按这两个值分配数组：

```c
/* client_fileinfo.c:400-401（4.10.2），408-409（5.0.3） */
group->fileinfo.naklist = safe_calloc(group->fileinfo.blocks, 1);
group->fileinfo.section_done = safe_calloc(group->fileinfo.sections, 1);
```

声明 2 KB 文件时 `blocks = 2`、`sections = 1`。

### 下标来自报文，且不比较

`client_transfer.c` 的 `get_naks()` 用报文提供的 `section` 直接写入数组：

```c
/* get_naks()，client_transfer.c:896（4.10.2），897（5.0.3） */
group->fileinfo.section_done[section] = 1;
```

`section` 是 16 位字段，取值 0–65535，与 `sections` 之间没有任何比较。写入位置由
`section` 直接决定，落在分配区之外。

### 从报文到越界写

`handle_done()` 把报文里的 `section` 存进 `nak_section_last`：

```c
/* handle_done()，client_transfer.c:973（4.10.2），974（5.0.3） */
group->fileinfo.nak_section_last = section + 1;
```

`client_loop.c` 以它为循环上界：

```c
/* client_loop.c:120（4.10.2），130（5.0.3） */
for (section = group->fileinfo.nak_section_first;
        section < group->fileinfo.nak_section_last; section++) {
    nak_count = get_naks(group, section, &naks);
```

循环依次以 0 到 `nak_section_last - 1` 为下标调用 `get_naks()`，超出声明尺寸的部分
落到分配区之外，写入破坏 glibc 块头，进程在下一次 `free()` 时收到 SIGABRT。

## 利用分析

触发只需要五个未认证的 UDP 报文：

1. ANNOUNCE，声明块大小
2. REG_CONF，完成注册
3. FILEINFO，声明一个 2 KB 的文件，使 `sections == 1`
4. 一个界内 FILESEG
5. DONE，`section` 填任意大于等于 `sections` 的值

第 5 个报文把 `section` 写进 `nak_section_last`，主循环随即以该值为上界调用
`get_naks()`，在 `section_done[section] = 1` 处越界写入。

写入内容是常量 `0x01`，单个字节，位置由 `section` 决定。写入跨度覆盖从
`section_done` 起始地址到 `section` 的全部字节，落入 glibc chunk 头部时破坏其
size 字段，进程在下一次 `free()` 时被 SIGABRT 终止。

实测 `section=4096` 时进程在一次触发后中止，日志以
`double free or corruption (!prev)` 结束；`section=1` 落在同一 chunk 内部，进程存活；
`section=2` 起即触碰块头。

## 修复建议

在 `get_naks()` 使用 `section` 之前做边界检查：

```c
if (section >= group->fileinfo.sections) {
    glog2(group, "Rejecting: section %d out of range", section);
    return 0;
}
```

`handle_done()` 在设置 `nak_section_last` 之前对 `section` 做同样限制。
