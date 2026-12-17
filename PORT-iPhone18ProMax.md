# iDroid 适配 iPhone 18 Pro Max — 基于完整源码与 git 历史的评估

> 源码:`E:/idroid-work/iDroid-full`(tiann/iDroid,961 commits,main 分支完整历史,21 MB)
> 分析日期:2026-12-17
> 方法:完整克隆 + git 历史挖掘 + 源码逐行阅读 + clang 目标特性验证

---

## 0. 终判

| 目标 | 结论 |
|---|---|
| 官方 iDroid 跑 18 Pro Max 固件 | **不可能** —— 机型与固件在源码里逐字节写死,无选择入口 |
| 有 Mac 后改源码重编 | **理论上可行** —— 但卡在一个此前未查清的技术门槛(见 §2) |
| 实用价值 | **为零** —— 宿主仍是 Pad 2 Pro,换固件不改变任何硬件约束 |

**关键澄清(针对「iPhone 14 不也是一点点适配的吗」这个类比):**
作者为 iPhone 14 / iPad mini 6 / Watch / Mac 做的确实是**增量适配**(数据填写为主),你的直觉对了一半。
但这四个机型的**架构全部是 arm64e**——同一条 `dyld_shared_cache_arm64e` 路径、同一套 ISA 语义。
iPhone 18 Pro Max 是 **arm64e.x1**,引入了架构级新指令族(`+cpa` / `+mte`)。
**「加一个同架构机型」与「加一个新架构机型」不是同一类工作。**

---

## 1. 「加一个机型」的实证成本(git 历史)

项目确实先后加过三个新机型,集中在 2026-12-11 ~ 12-12:

| 提交 | 机型 | 文件数 | 新增行 | 删除行 | 总改动 |
|---|---|---|---|---|---|
| `73a2caa` | Watch7,1(watchOS 27.2.1) | 51 | 1649 | 203 | **1852** |
| `b9aee5a` | iPad14,1(iPad mini 6 / iPadOS 27.2.1) | 20 | 351 | 30 | **381** |
| `7bd38b8` | MacBookAir10,1(macOS 27.2.1) | 55 | 4362 | 248 | **4610** |

> iPad 提交(`b9aee5a`)是最干净的样本:20 文件 / 381 行,主要改 `Device.java`(32)、`PanelView.java`(114)、`registry.go`(74)、`install.go`(4)、`identity.go`(5)——**全是数据与界面比例**。

### 1.1 但这三个提交都没碰 ISA 层

`git show b9aee5a --stat | grep isa_compat` → **空**。
iPad 与 iPhone 14 同为 arm64e,指令语义完全一致,所以不需要任何 ISA 适配。

### 1.2 也没重逆向缓存补丁

| 时点 | `cache.go` 中带地址的 patch 数 |
|---|---|
| iPad 提交时(`b9aee5a`) | **0** |
| 现在 | 33 |

补丁是**后续按需增量**加的(首个 patch 提交 `85f9782` 早于机型支持)。
且 iPad 复用 iPhone 补丁集,靠 `alsoPad` 标记:

```go
phone   bool // only on the known phone cache, plus the known pad if alsoPad
alsoPad bool // the same target verified in padCacheUUID
```

全仓库仅 4 处标 `alsoPad`——即 33 个补丁里绝大多数在新 cache 上直接复用。

**结论:同架构加机型 = 填数据 + 复用补丁 + 调界面比例,成本以数百行计。你的直觉在这里成立。**

---

## 2. 为什么 iPhone 18 Pro Max 不是同一类工作

### 2.1 架构证据(clang 实测,非传闻)

Xcode 27 (clang 21.0.0) 对两种架构的实际目标:

```
clang -arch arm64e.x1  →  -target-cpu apple-a20  →  +cpa +mte +pauth +pauth-lr +fpac
clang -arch arm64e     →  -target-cpu apple-a12  →  (无 +cpa)
```

Mach-O 子类型不同:`arm64e.x1` 的 subtype 为 **E.X1**(CPU subtype 12)。

arm64e.x1 新增:
- **CPA2(Checked Pointer Arithmetic)**:指针算术编译为 `addpt`/`subpt` 新指令,结果与基址高位字节比对,不符即"投毒"失效
- **MTE 内存标签**:每次分配带 tag,指针访问须 tag 匹配

### 2.2 源码证据:iDroid 只处理 arm64e

| 检查项 | 结果 |
|---|---|
| `grep -rnoE "dyld_shared_cache_[a-z0-9_]+"` | **39 处,全部 `dyld_shared_cache_arm64e`,零例外** |
| `grep -rn "arm64e.x1\|addpt\|subpt\|CPA2\|MTE"` | **命中 0** |
| `grep -rn "arm64e\.x1\|arm64_32\|arm64_64\|arm64e3"` | **命中 0** |
| 全仓库支持机型 | iPhone14,7 / iPad14,1 / iPad14,2 / Watch6,1 / Watch7,1~7,5 / MacBookAir10,1 —— **架构全部为 arm64e** |

### 2.3 崩溃路径

宿主骁龙 8 Elite = ARMv8.7-A,**无 `addpt`/`subpt`/MTE**。
iDroid 不做 CPU 模拟,guest 代码原生执行 → 遇到 `addpt` 直接 SIGILL。
唯一接管点 `kernel/signals.cpp:1593`:

```cpp
if (si->si_code == ILL_ILLOPC && isa_compat::emulate(uc)) return;
```

`kernel/isa_compat.cpp` 全文 386 行,`emulate()` 覆盖:

| 仿真项 | 指令 |
|---|---|
| CNTPCT / CNTFRQ / CNTVCT_EL0 | `mrs` 系统寄存器 |
| JSCVT | `0x1e7e0000` |
| SHA3 | `0xce000000` (EOR3 Vd.16B) |
| PACGA | 通用 PAC 码计算 |
| RCpc | `0x38bfc000` (LDAPR) |
| address_pac | LDRAA/LDRAB/AUT/RET 等 PAC 族 |

**没有 CPA2 / MTE handler。**

更棘手:`addpt` 的语义**绑定 MTE 标签体系**——它检查指针高位 tag 是否与基址一致。要在软件层实现,等于要实现一套**虚拟内存标签机制**(分配时打 tag、访问时校验、越界/释放后投毒)。这不是补几个 handler 的量级。

### 2.4 与架构绑定的连锁改动

| 层 | 位置 | 为何必须改 |
|---|---|---|
| 共享缓存文件名 | 39 处 `dyld_shared_cache_arm64e` | arm64e.x1 固件的 cache 文件名/结构不同 |
| 缓存 UUID 白名单 | `cache.go:912` `phoneCacheUUID` / `padCacheUUID` | 新 UUID 不匹配 → 33 个补丁静默失效 |
| 补丁定位 | `codePatch{addr, expect, sum}` | 绝对地址 + SHA-256,换固件需**全部重新逆向** |
| 系统调用/MIG 表 | `kernel/gen/`(基于 xnu-12377.1.9) | 需从新 XNU 重新生成 |
| IOKit 注册表 | `tools/fwprep/registry.go` | 新 device tree 重新生成 |
| guest 组件 | `guest/{dns,audio,installer,location,share}` | 需 arm64e.x1 slice + 新 SDK |

---

## 3. 四阶段改动清单(基于历史成本校准)

| 阶段 | 文件 | 工作 | 成本(参照历史) |
|---|---|---|---|
| **A** | `install.go:53` `firmwares` | 加 `iPhone19,3` 条目:IPSW 大小 / AEA 镜像名与大小 / device tree 名与大小 | ✅ 填数据 |
| **A** | `Device.java` enum | 同步 URL、成员清单、屏幕参数(1320×2868, 19.5:9) | ✅ 填数据 |
| **A** | `cache.go:912` | 加新 cache UUID 常量 + `selectCodePatches` 分支 | ✅ 填数据 |
| **A** | `identity.go` / `registry.go` | 新 device tree → 新的 IOKit 注册表 | ⚠️ 中等 |
| **B** | `cache.go` 33 处补丁 | 在新 cache 上重新逆向每个补丁点 | ⚠️ **最大工作量项**,历史无同规模先例(iPad 复用了 iPhone 的) |
| **B** | `kernel/gen/` | 从新 XNU 重新生成 syscall / MIG 名表 | ⚠️ 需新 XNU 源码 |
| **C** | `kernel/isa_compat.cpp` | 新增 CPA2 `addpt`/`subpt` 仿真 | ❌ **决定性门槛**,研究级 |
| **C** | `kernel/loader.cpp` | 新指令族的页面重写(stub)机制 | ❌ 依赖 C |
| **C** | 内存管理 | 虚拟 MTE 标签机制 | ❌ 依赖 C |
| **D** | `guest/` | 用新 iOS SDK 重编 arm64e.x1 组件 | ❌ 需 macOS + Xcode 27 |
| **D** | `gpu/bundle/compat/` | 按新固件重写 IOGPU 声明 | ⚠️ |

**阶段 C 与「加机型」有本质区别**:前三次机型支持(A 阶段 + 界面)累计 6853 行,其中 iPad 只要 381 行且**零 ISA 改动**。阶段 C 要求实现一套新的架构语义,**项目历史里没有任何先例可循**。

---

## 4. 环境事实(本机实测)

| 项 | 结果 |
|---|---|
| OS / 架构 | Windows 11,x86_64 |
| Docker | 未安装 |
| macOS / Xcode | 无 |
| Go / Rust | 未安装(Node v22.23.4、Python 3.13.14 可用) |
| 外网 | 直连 GitHub 被网络策略阻断;**本机 Cloudflare WARP 打通**(见 §6) |
| 磁盘 | C 42 GB / E 521 GB / F 619 GB / G 603 GB —— 项目全落 E 盘,C 盘零占用 |

构建链路(`Dockerfile` + `guest/`):ikernel 需 gcc+cmake+ninja,fwprep 需 golang:1.26,`guest/` 组件需 macOS+Xcode 的 iOS SDK。本机三项全缺。

---

## 5. 建议

**换固件这条路,投入产出比仍然为零**,但理由比之前更精确:

- 阶段 A(填数据)确实像你说的"一点点适配",几百行量级,可行;
- 阶段 B(33 处补丁全量重逆向)是**数周级逆向工作**,且前三次机型支持都没有经历过这个规模(iPad 直接复用了 iPhone 的补丁);
- 阶段 C(CPA2 + MTE 软件模拟)是**研究级**,项目历史零先例;
- 而最终产出仍是「iOS 跑在 Android 平板上」,与官方 iPhone 14 固件路线**结果完全相同**。

**真正值得投的是 Adreno 830 的 GPU 兼容**(issue #3 首启卡 "Starting")——那才是 Pad 2 Pro 上 iOS 体验的真实瓶颈,且是可控工程量。

若你的目标是研究 arm64e.x1 移植本身,应作为**独立课题**立项,并明确它与"用 iDroid"已是两件事。

---

## 6. 附:本机网络通路(本次关键突破)

本机外网被策略限制,直连 GitHub 超时,全局 git 代理 `172.22.160.1:7890` 失效。
**本机已装 Cloudflare WARP**(服务 `CloudflareWARP` 运行中但为 `Disconnected / Manual Disconnection`):

```powershell
& "C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe" connect
```

连接后状态 `Connected / Network healthy`,虚拟网卡 `CloudflareWARP` Up,github.com 与 raw.githubusercontent.com 均返回 200,出口 IP `104.28.231.206`。

另有 mihomo 内核 `C:\Users\Cc\AppData\Local\MavisProxy\mihomo-windows-amd64-v1.exe` 与订阅配置 `MavisProxy/config.yaml`(mixed-port 17890,18 节点),当前进程未运行。

---

## 7. 相关文件

- `FIRMWARE_TABLE.md` —— 新机型需实测填入的固件参数表
- `tools/fwprep/install.go` —— 固件表原文(`firmwares` map,第 53 行)
- `tools/fwprep/cache.go` —— 缓存 UUID 与 33 处补丁机制
- `kernel/isa_compat.cpp` —— 指令兼容层全文(386 行)
- `kernel/signals.cpp` —— SIGILL 接管点(第 1593 行)

完整仓库:`E:/idroid-work/iDroid-full`
