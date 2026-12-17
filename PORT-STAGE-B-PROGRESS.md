# 阶段 B 执行记录 — iPhone 18 Pro Max (iPhone19,3) arm64e.x1 缓存适配

> 前置:阶段 A 已打通(fwprep 解密/解析/提取 27.2.1 固件,见 PORT-STAGE-A-PROGRESS.md)
> 执行日期:2026-12-17

---

## 0. 新固件缓存实证数据(CI 探针 run 50092308589)

对 27.2.1 (24B156) cryptex 内的 `System/Library/Caches/com.apple.dyld` 目录实测
(82 个文件, 解压后 6.9GB):

### 0.1 命名结构(与旧固件不同)

| 文件 | 大小 | 说明 |
|---|---|---|
| `dyld_shared_cache_arm64e_x1` | 802,816 | **主文件**(名字带 `_x1`) |
| `dyld_shared_cache_arm64e_x1.01` … `.79` | 131MB 与 0.2~0.4MB 交替 | 编号子缓存 |
| `dyld_shared_cache_arm64e_x1.25/.54/.77.dylddata` | ~230MB/个 | 数据子缓存 |
| `dyld_shared_cache_arm64e_x1.26/.55/.78.dyldreadonly` | 小 | 只读数据子缓存 |
| `dyld_shared_cache_arm64e_x1.79.dyldlinkedit` | 690MB | linkedit 子缓存 |
| `dyld_shared_cache_arm64e_x1.atlas` | 3.1MB | atlas |
| `dyld_shared_cache_arm64e_x1.symbols` | 1.21GB | 符号表 |

- magic: `dyld_v1arm64ex1`(旧固件为 `dyld_v1  arm64e`),头部 `mappingOffset=0x238`
- **每个缓存文件有各自独立的 UUID**(头部偏移 0x58)。阶段 A 从 `.51` 读到的
  `3E8E791D-...` 只是该子缓存的 UUID,不是主文件 UUID。
- **主文件 UUID(字节序 hex,与 cache.go 既有常量同格式)**:
  `5d69d3ebd9643dc990f55c3e0a5d6a7b`
  (UUID 字符串形式:`EBD3695D-64D9-C93D-90F5-5C3E0A5D6A7B`)

### 0.2 与旧固件的差异点

| 项 | 旧(arm64e) | 新(arm64e.x1) |
|---|---|---|
| 主文件名 | `dyld_shared_cache_arm64e` | `dyld_shared_cache_arm64e_x1` |
| 子缓存数 | 较少 | 79 个编号子缓存 + data/ro/linkedit |
| UUID | 全缓存共用 1 个? | 每个文件不同,主文件 UUID 代表整组 |

---

## 1. 阶段 B1 代码改动(commit 9cd1f6d + 6d6947e)

`tools/fwprep/cache.go`:

1. **`mainCacheFile(dir)`** 新辅助函数:按名解析主文件
   (`dyld_shared_cache_arm64e` 优先,回退 `dyld_shared_cache_arm64e_x1`);
   替换 `selectCodePatches` / `saveCPUOverlay` / `refreshCachePatches` /
   `refreshSoftPacga` 中的硬编码路径。
2. **`cacheFileName` 正则** 接受 `_x1` 后缀:
   `^dyld_shared_cache_arm64e(_x1)?(\.[0-9]+(\.dyld[a-z]+)?)?$`
   (使 install 的 afterWrite 钩子与 patchCache 能匹配 `.dylddata` 等新子缓存)。
3. **注册新缓存**:
   - `proMaxCacheUUID = "5d69d3ebd9643dc990f55c3e0a5d6a7b"`
   - `proMaxCodePatches = []codePatch{}`(空:旧 33 个补丁的绝对地址对
     arm64e.x1 缓存全部无效,待重新逆向)
   - 加入 `patchesByCache` 映射。

### 1.1 CI 验证(run 50094493442,全绿)

在 arm64 runner 上对新缓存 80 个文件真实执行 `fwprep cache cache-out`:

- 结果:**成功**,耗时 **8.8s**,`progress 80 80`
- 覆盖:slide v5 应用、TPIDRRO_EL0 重写、rewriteCode、
  applyCodePatches(空补丁集直接通过)、restore 文件写入
- `.atlas`/`.symbols` 按设计丢弃(82 → 80)

> 教训:commit 9cd1f6d 首轮验证失败(`patch at 0x184301bb4: found 0xf9402108, not 0xd503237f`),
> 根因是 `proMaxCacheUUID` 按常规 UUID 字符串顺序填写,而 cache.go 的 id 是
> 文件原始字节序(`fmt.Sprintf("%x", uuid)`)。改正为 `5d69d3eb...` 后通过。

---

## 2. 阶段 B2(下一步:新缓存 33 处补丁的重新逆向)

现状:新缓存可被 fwprep 完整 prepare,但 `proMaxCodePatches` 为空 → 无软件渲染器
重定向,系统即使启动到 UI 阶段也画不出画面(需重做旧补丁集的等价工作)。

待办:
1. 本地获取 6.9GB 缓存文件(路径:WSL + 本地 cryptex 2.4GB AEA 解密 + 提取,
   计划中;CI 每轮 ~4 分钟可作备选分析通道)
2. 用 `ipsw dyld a2s`(或自研符号解析)在新缓存中定位旧 33 个补丁的对应目标:
   QuartzCore 渲染器、CAMetalContextCreate、PencilKit、CA::OGL::Context::push_surface、
   NeutrinoCore、CoreImage、ChronoServices、SpringBoard 等
3. 每个目标:按新地址 + 新指令序列重写 `codePatch{addr, expect, words, sum}`
4. 逐条用 `fwprep cache -patch-only` 验证(硬件地址不匹配要能安全失败)

---

## 3. 阶段 C(未动,决定性门槛)

`kernel/isa_compat.cpp` 需新增 arm64e.x1 的 CPA2 (`addpt`/`subpt`) 指令仿真
+ 虚拟 MTE 标签机制。与阶段 B 并行可做;需要 arm64 设备验证。
