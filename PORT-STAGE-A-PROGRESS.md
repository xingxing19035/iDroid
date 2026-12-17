# 阶段 A 执行记录 — iPhone 18 Pro Max (iPhone19,3)

> 目标:把 iDroid 的固件层适配到 iPhone 18 Pro Max
> 执行日期:2026-12-17
> 状态:**阶段 A 部分完成**(固件参数已从真实 IPSW 提取并写入源码;cache UUID 待解密 cryptex 后填入)

---

## 已完成(本轮实际动手)

### 1. 机型与固件确认(真实数据,非推测)

| 项 | 值 | 来源 |
|---|---|---|
| 机型标识 | **iPhone19,3**(iPhone 18 Pro Max,US) | theapplewiki |
| BoardConfig | V64AP(另有 iPhone19,7 = V64sAP,双卡版) | theapplewiki |
| SoC | A20 Pro / t8160,cpid 33120,bdid 12 | ipsw.me API |
| iOS 版本 | 27.2.1(build **24B156**,已签名) | ipsw.me API |
| IPSW URL | `https://updates.cdn-apple.com/2026FallFCS/72981b11-802f-4be1-8345-01eecd9908fe/iPhone19,2,iPhone19,3,iPhone19,7_27.2.1_24B156_Restore.ipsw` | ipsw.me API |
| IPSW 大小 | **13,722,853,603** 字节 | ipsw.me API |

> 另有 27.3 / 24C69 已签名(14,086,689,919 字节)。当前选择 27.2.1,与 iDroid 现有 iPhone 14 固件的 iOS 版本一致,减少变量。

### 2. 从 IPSW ZIP 中央目录提取真实成员参数

方法:HTTP Range 读取 IPSW 尾部 1 MB,解析 ZIP/ZIP64 中央目录(无需下载 13.7 GB)。

| 成员 | ZIP 存储大小 | 解压后大小 | 用途 |
|---|---|---|---|
| `Firmware/all_flash/DeviceTree.v64ap.im4p` | 69,166 | 69,192 | device tree |
| `141-68931-116.dmg.aea` | 2,415,919,104 | 2,415,919,104 | **OS cryptex(共享缓存所在)** |
| `141-68953-112.dmg.aea` | 9,529,458,688 | 9,529,458,688 | System 卷 |
| `141-68945-116.dmg.aea` | 553,648,128 | 553,648,128 | AP / ExclaveOS(未用) |
| `141-68940-115.dmg.aea` | 260,046,848 | 260,046,848 | RecoveryOS(未用) |

布局与 iPhone 14 一致:有 cryptex,共享缓存位于 `private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld`。

AEA 密钥(从 theapplewiki 的 `Keys:RaveB_24B156_(iPhone19,3)` 获得):
- RootFS `141-68953-112.dmg.aea`: `cJjvkPpP42zGbtFzb6wKkBB2yVewR77OCbw6EayFUoo=`
- Cryptex1,SystemOS `141-68931-116.dmg.aea`: `vK+Uzwzb5j18IgU2EeD+tY74jI35dUbDm0/lIgpDaA8=`

注:fwprep 实际从 AEA 元数据里的 `com.apple.wkms.fcs-key-url`(= `https://wks.sd.apple.com`)自动取私钥,无需手工密钥。

### 3. 已写入源码的改动

**`tools/fwprep/install.go`**
- 新增 `proMaxDevice = "iPhone19,3"` 常量
- 新增 6 个固件参数常量(IPSW 大小、system/cryptex 镜像名与大小、device tree 名与大小)
- 在 `firmwares` map 中加入 `proMaxDevice` 条目

**`app/src/dev/idroid/panel/Device.java`**
- 新增 `PROMAX(...)` enum 条目,含下载 URL、成员清单、大小、屏幕比例 1320/2868
- 在 `listed()` 白名单中加入 `PROMAX`

### 4. 数据一致性核对

| 层 | device tree 大小 | 说明 |
|---|---|---|
| `Device.java`(ZIP 存储) | 69166 | 下载器按 ZIP 内大小校验 |
| `install.go`(解压后) | 69192 | fwprep 按解压后大小校验 |

两个数值不同但都正确——与 iPad 条目的处理方式一致(40094 vs 40079)。

---

## 未完成(客观阻塞)

### cache UUID(阶段 A 的最后一块)

`cache.go:912` 的 `phoneCacheUUID` / `padCacheUUID` 是补丁分发白名单。iPhone19,3 的真实 cache UUID **必须实测**,不能编造。

测法:
1. 下载 cryptex 镜像 `141-68931-116.dmg.aea`(2.4 GB)
2. 用 `fwprep decrypt` 解密(它会自动向 Apple key server 取私钥)
3. 挂载解密后的 DMG,读 `System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e` 偏移 `0x58` 处 16 字节
4. 得到 UUID 后加入 `patchesByCache` 分支

阻塞点:本机**无 Go 工具链**(go.dev 下载被网络策略挡),且 cryptex 镜像需从 13.7 GB IPSW 中提取。

### 阶段 B / C / D

见 `PORT-iPhone18ProMax.md` §3。核心:C 阶段需实现 CPA2 `addpt`/`subpt` + 虚拟 MTE 标签机制,项目历史零先例。

---

## 下一步(按可执行性排序)

1. **拿到 Go 工具链** → 编译 fwprep → 解密 cryptex → 填真实 cache UUID(阶段 A 收尾)
2. 阶段 B:在新 cache 上重新逆向 33 处补丁点(需数周)
3. 阶段 C:ISA 兼容层(需 macOS + Xcode 27 + 研究级工作)
4. 全程需 arm64 设备验证

---

## 附:本轮用到的 Range 读取脚本(可复用)

```python
import struct
# d = 从 IPSW 尾部 1MB 的 Range 响应
sig = b'PK\x01\x02'
pos = 0
while True:
    i = d.find(sig, pos)
    if i < 0: break
    v = list(struct.unpack_from('<IHHHHHHIIIHHHHHII', d, i))
    c, u, nl, el, cl = v[8], v[9], v[10], v[11], v[12]
    name = d[i+46:i+46+nl].decode('utf-8', 'replace')
    extra = d[i+46+nl:i+46+nl+el]
    lo = v[16]
    if c == 0xffffffff or u == 0xffffffff or lo == 0xffffffff:
        p = 0
        while p + 4 <= len(extra):
            h, s = struct.unpack_from('<HH', extra, p); p += 4
            if h == 1:  # ZIP64 extended information
                q = list(struct.unpack_from('<' + 'Q'*(s//8), extra, p))
                if u == 0xffffffff and q: u = q.pop(0)
                if c == 0xffffffff and q: c = q.pop(0)
                if lo == 0xffffffff and q: lo = q.pop(0)
                break
            p += s
    print(name, 'zip=', c, 'unzip=', u, 'offset=', lo)
    pos = i + 46 + nl + el + cl
```
