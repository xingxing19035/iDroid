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

## 3. 阶段 B 本地执行链路(2026-12-18 打通)

### 3.1 下载损坏与修复
- 首轮本地 AEA CRC32 `0xf0620e5a`,而 IPSW ZIP 中央目录记录的成员
  `141-68931-116.dmg.aea` CRC32 为 `0x75ff91bd` → 文件损坏(WARP 断连续传所致)。
- `scripts/refetch_cryptex.py`(E:/)8MB 分块重试重下,CRC 校验通过
  (`cryptex_24B156_fix.aea`,2,415,919,104 字节)。

### 3.2 解密 + 提取(本地完成)
- WSL 内 `fwprep-linux decrypt` 成功 → `cache-work/cryptex.dmg`(6.2GB)
- `fwprep-linux extract ... "System/Library/Caches/com.apple.dyld"` →
  `cache-work/cache-out`,**82 个文件 / 6.9GB**,主文件头部 UUID
  `5d69d3ebd9643dc990f55c3e0a5d6a7b` 与 `proMaxCacheUUID` 一致。

### 3.3 新缓存结构实证
- 每个子缓存自带 1 条 mapping(头 0x10/0x14,`fileOff=0`)→ `vmaddr - map.addr` 即文件偏移;
  另有 0x138 的 56 字节 slide mapping 表(fwprep 用)。
- `.symbols` 文件是**完整的本地符号库**:头 0x48 `localSymbolsOffset=0x4000`,
  内含 `dyld_cache_local_symbols_info`(nlistOffset 0x12a50 / 16,217,061 条 nlist_64,
  strings 949MB,4771 个 dso 分组)。可离线按名字查到任意函数/方法地址。
- 头部 UUID 字节序与 cache.go 约定一致。

### 3.4 新 ISA 解码工具(`scripts/dcache.py` + `scripts/arm64x1.py`,E:/)
- Capstone 5.0.7 不能解码 arm64e.x1 新指令;已按 LLVM `AArch64InstrFormats.td`
  补充解码:
  - FEAT_PAuth_LR(v9.5):`paciasppc/pacibsppc/pacnbiasppc/pacnbibsppc`,
    `autiasppc/autibsppc #imm`,`retaasppc/retabsppc #imm`,
    `autiasppcr/autibsppcr Xn`,`retaasppcr/retabsppcr Xn`,`pacia/autia171615`,`pacm`
  - FEAT_CPA:`addpt/subpt Rd,Rn,Rm,lsl #0..7`,`maddpt/msubpt Rd,Rn,Rm,Ra`
- 函数入口为 `pacibsppc`(0xDAC1A7FE),返回为 `retabsppc/retabsppcr`(带签名位置偏移)。
- LLVM 参考源码在 `E:/idroid-work/llvm-src`(稀疏检出 AArch64 目标与 MC 测试)。

---

## 4. 阶段 B2 进度:proMaxCodePatches 已完成 31 / 33

### 4.1 第一批(commit 0684709,经真实 prepare 验证)
| # | 旧地址 | 新地址 | 改动 |
|---|---|---|---|
| 1 | 0x184301BB4 | **0x18426657C** | `AccelServer::renderer()` pacibsppc → `b Server::sw_renderer`(0x1845CCBBC) |
| 2 | 0x1843D6800 | **0x184339744** | `query_displays` `add x21,x0,x19`(5s)→ `add x21,x19,x0,lsl #3`(字 0x8B000E75,与原补丁同字同 sum) |
| 3 | 0x1846BA540 | **0x184614BFC** | `CAMetalContextCreate` → `mov x0,#0; ret` |
| 4 | 0x1CADFADFC | **0x1C9D3CD0C** | `+[PKMetalResourceHandler sharedResourceHandlerWithDevice:]` pacibsppc → `cbz x1, -[PKSelectionView editingInteractionConfiguration]`(0x1C9D74820) |

验证:WSL 重建 fwprep-linux → `fwprep cache /mnt/e/idroid-work/cache-test`(cache-out 副本)
→ `progress 80 80` / `PREP_OK`,四处的指令字均已变为补丁字。

### 4.1b 第二批(commit 4e63bf4,d003f77)
| # | 旧地址 | 新地址 | 改动 |
|---|---|---|---|
| 5 | 0x18434F8C4 | **0x1842B3840** | `CA::OGL::Context::push_surface`(0x1842B37B8) 未命中分支: `mov x0,x21; mov x1,x20; bl Context::track_surface(0x18435899C,新 build 的 add_surface); b 0x1842B3878` |
| 6 | 0x1A59AD2A8 | **0x1A51881C0** | `-[CIContext initWithOptions:]` GL 回退 `bl objc_msgSend$internalGLContextWithOptions:`(0x1A804EFB0)→ 同形 stub `internalSWContextWithOptions:`(0x1A804EFE0) |
| 7 | 0x1A59AD100 | **0x1A5188018** | `tbz w0,#0, cold.2`("No supported back-end renderer is usable.") → nop;sum 与原补丁相同 |
| 8 | 0x1B0929CE8 | **0x1B074E658** | `FigCapturePreloadShadersInternal_block_invoke_2` 中 `bl PrewarmThreadSafeSBPs` → nop |
| 9 | 0x1C5B15168 | **0x1C4B77770** | `-[SBHIconLibraryTableViewController _setupLibrary]`: 类槽 0x1E1839DD0(Spotlight 引擎)→ 同页 0x1E1839DB0(SBHIconLibraryPredicateQueryEngine),仅改 ldr 偏移 `0x1F946E900`→`0xF946D900` |
| 10 | 0x1B409055C | **0x1B35BB178** | `+[PUIImageOnDiskFormat defaultFormat]` 由 `b objc_msgSend$defaultATX` 改为 `b +[PUIImageOnDiskFormat png]`(0x1B3611510) |

验证:`fwprep cache -patch-only /mnt/e/idroid-work/cache-test` → `PATCH_OK`,
对 10 处指令字回读全部匹配(cache-test 中 1-4 已应用被跳过,5-10 新应用)。

### 4.2 剩余 23 处(按旧补丁语义逐一重定位)
已核对到新符号的目标包括:`-[NUDevice_iOS _newRendererWithOptions:error:]`(0x1BECD0CE4,
旧 0x1BFA6F470)、`CA::OGL::Context::push_surface`(已做)、`+[CIContext ...]`(已做)、
`-[SBHIconLibraryTableViewController _setupLibrary]`(已做)、`_rtPTPClockServer_registerClientInternal`(0x226C4AA80)、
`_FigCapturePreloadShadersInternal`(已做)等。
剩余:QuartzCore 扩展色域位(0x1843DA054)、WebCore PlatformCALayer contentsFormat(0x1A0687AC4)、
PosterBoard posterPC 快照、`_FBSSnapshot` 广色域、PRSCodableImage / PFParallaxAssetResource /
PFFigEncodeCVPixelBuffer x2 的 UTType/编解码常量、H264SW 间隙判断、WeatherUI x4、
ChronoServices IconStore x2、SpringBoard SBCreateSnapshot x2、layeredIconCache、AirPlay x4。

注意(新 build 的代码形态变化):
- 外部符号调用统一走本 dylib 的 stub:`adrp x16; add x16; br x16`(直接跳真函数)或
  `adrp x17; add x17; ldr x16,[x17]; braa x16,x17`(认证 GOT);`objc_msgSend` 选择器 stub 为
  `adrp x1; add x1,sel; b objc_msgSend`。可用 `scripts/anno.py` 注解反汇编。
- 导出常量(如 UTTypePNG)不再由 `adrp/add` 直接寻址,改为 `$lazyGOT` 槽 + loadHelper
  (如 `_UTTypePNG$lazyGOT` 0x1E2F2A170、`_UTTypeHEIC$lazyGOT` 0x1E2F2A148,辅助函数返回页基址
  0x1E2F2A000,再 `ldr [x8,#imm]`);其值在 cache-test 中解析为 0x1E0BDA790 / 0x1E0BDA8B8。
- 部分导出函数不在本地符号库内(如 CMClockGetHostTimeClock),AirPlay 4 处需先解析
  GOT/stub 或改用等效可定位调用。


### 4.3 第三批(第 11-25 处,均经 `fwprep cache -patch-only cache-test` 与回读验证)

| # | 新地址 | 说明 |
|---|---|---|
| 11 | 0x1BECD0D48 | NeutrinoCore -[NUDevice_iOS _newRendererWithOptions:error:] 无 Metal 分支改为 NUSoftwareRenderer |
| 12 | 0x1A7B65770 | BackBoardServices _FBSSnapshot 强制标准色域(mov w2,#0) |
| 13 | 0x1842BE804 | QuartzCore -[CADisplay supportsExtendedColors] 返回 YES |
| 14 | posterPCProMax | PosterBoard PBFHomeScreenPreviewImageBuilder 改 UIKit 位图渲染 |
| 15 | 0x1A0990F5C | WebCore RenderLayerBacking::screenContentsFormats() 只报 RGBA8 |
| 16 | 0x1C50FF3F4 | PRSCodableImage 目标 UTTypeHEIC 槽改为 UTTypePNG 槽 |
| 17 | 0x1B36CF7A8 | PFParallaxAssetResource 同上改为 PNG |
| 18-23 | 0x226C4AB74 等 | AirPlaySupport rtPTPClockServer(host 时钟代替 CM8021ASClock,6 条) |
| 24 | 0x2434CB100 | H264SW cbz w8 改为 cbz w8,#0xC(非参考 B 帧重复 frame_num,与原补丁同字同 sum) |
| 25 | 0x1C11ED934 + 0x1C1266A00 | IconServices _prepareImagesForImageDescriptors 内联的 layered-icon 缓存排除:clock.base/calendar.base 走缓存,trampoline 在 __TEXT 尾部零填充 |

验证:`wsl_build_patch.sh` 输出 BUILD_OK / PATCH_OK;`ct.py` 回读 patch 后字全部匹配
(0x2434CB100 = 0x34000068;0x1C11ED934 = 0x1401E433;0x1C1266A00 起 20 字全对)。

### 4.4 第四批(第 26-31 处,均经真实 prepare 与回读验证)

| # | 新地址 | 原词 -> 新词 | 语义 |
|---|--------|--------------|------|
| 26 | 0x2434CB100 | 单字 0x34000068 | H264SW frame_num 回绕(早于 commit 8e6c900) |
| 27-28 | 0x1B36D8AB8 / 0x1B36D8C98 | adrp/add 'hvc1' -> 'jpeg' 常量对象 0x1E56A43A8 | PFFigEncodeCVPixelBufferToData/ToURL 编码器对象换 jpeg(commit 8e6c900) |
| 29-30 | 0x18BD71018 / 0x18BD71068 | 两个格式分支 b -> 无条件落 PNG("public.png" 0x18BD710BC) | ChronoServices IconStore: heic 编码失败 -12782,改为 PNG 路径(commit b209e67) |
| 31 | 0x2035E8A64 | tbz w0,#0 -> b +0x18(false 路径) | WeatherUI WeatherConditionBackgroundModel.canShowAnimatedBackground 走 disabled,保持渐变背景(commit b209e67) |
| 32 | 0x2035AA87C | b.eq 0x2035AAD80 -> b 0x2035AAD80 (0x54002820 -> 0x14000141) | WeatherUI executeRequests: 清空 pendingRequests 后无条件走空队列出口,不再进入 VFX 批处理(commit 05f4b27) |

### 4.5 剩余 2 处旧补丁语义对应的新目标(未完成,改走真机崩溃定位)

- WeatherUI WeatherConditionBackgroundManager.play(旧 0x2051E8F9C -> MicaBackgroundAnimation 非 VFX play): play 强制惰性 VFXScene 导致 nil Metal device 崩溃。
- WeatherUI WeatherConditionBackgroundManager.pause(旧 0x2051E9018): 同步调用 completion 后走常规返回。

**2026-12-18 静态分析结论(已完成大量排除工作):**

1. 上游 tiann/iDroid 的定位方式本身就是**真机崩溃回溯**(#1911 回溯直接给出旧缓存
   pause 返回路径 0x2051e9050),静态定位同样困难的 play/pause 应沿用该路径:
   先刷入含 31 条补丁的缓存,取 Weather.app 崩溃日志,回溯帧即为新缓存的
   play/pause 地址。这是与"真机验证"步骤合并的必经之路。
2. #1911 崩溃链(旧缓存,内→外): swift_getObjectType ← VFX 框架 5 帧
   (0x1b25ed4cc/0x1b25e85e0/0x1b25e8298/0x1b25eca08/0x1b25ec1f8)
   ← WeatherUI 0x204eb3678 ← MapsUI 0x1c7c1b834 ← MapsUI 0x1c7c1bf5c
   ← WeatherUI 0x204e97644(scene 强制函数) ← 0x2051e9050(pause 返回路径) ← Weather.app。
   新缓存同为 24B156,WeatherUI 之外的框架布局基本不变
   (VFX 0x1b1bf2000..0x1b2bae000、MapsUI 0x1c7a71000..0x1c7c67000 地址可直接对上),
   WeatherUI 内部则完全重排,不能按旧偏移平移。
3. WeatherConditionBackgroundManager 类(Swift,非 @objc 类,无 runtime class):
   - 描述符 0x203a93e74(name→"WeatherConditionBackgroundManager"@0x203a59e60,
     注意相邻 0x203a59e7c 是另一个串 "WeatherConditionBackgroundManagerType");
   - 类型元数据访问器 0x203584270(缓存槽 0x276289f70),WeatherUI 内**零**直接
     调用者(仅 app 经 GOT 槽调用);
   - 14 个存储字段,偏移向量 0x276289fc0 起: 0x10/0x18/0x20/0x28/0x38/0x40/0x68/
     0x90/0x98/0xa0/0xa8/0xb0/0xb8/0xc0;__IVARS__ 记录 0x26a08b1f0(14 项);
   - 该构建**不使用描述符 vtable 表**(描述符尾部无 25 项方法表),方法经运行时
     元数据分派;元数据区 0x27628a030 起散布 impl 指针: 0x2038cfefc(async 入口,
     帧 0xC1,body 0x203585738——body 构建 "VFXBackground…" 字符串,疑似 scene
     构造/setup;仅其 thunk 一个调用者,即全部调用走元数据分派)、0x2036af744、
     0x2036aed70(async thunk,body 0x203588908)、0x20396e22c/0x20396e240
     (paciza+swift_task_create 风格 @objc async 包装,背后的槽 0x203600430/
     0x203600434 实为泛型辅助函数 b 0x2035e6304/0x2035e59ec,已排除)。
4. 指令形状差异: 新构建间接调用全部为带签名 blraa(全 WeatherUI 12750 处,
   裸 blr 0 处),旧 pause 的 4 词形状(cbz/mov x20,x19/blr/b)及其放宽变体
   (cbz/mov/blraa/b、mov x20,x19 后 4 词内 blraa 等)在新 WeatherUI 中
   均无匹配——编译器寄存器分配与指令调度已完全改变,4 词签名不可用。
   旧 pause 原始 4 词的 sum 也无法由补丁词反推(暴力 word3 imm26 全空间无解)。
5. 已排除的候选: 0x2051ec290(新缓存该址为 C++ HOAZoomParameterInfo 代码)、
   f0 0x2035a4f88/0x203887900(批处理循环)、0x2035a5710(容器扩容 async 辅助,
   此前误判为 scene getter)、0x2035e59ec/0x2035e6304(泛型 enum 投影)、
   manager 描述符区的 6 个反射辅助 impl。

**结论: 不再消耗静态分析,阶段 B 以 31/33 收口,play/pause 交给真机验证阶段
(崩溃回溯直接给地址),随阶段 C 真机流程一起完成。**

## 5. 阶段 C(进行中,第一步已完成并推送: commit 3fed7cf)

### 5.1 已完成: FEAT_PAuth_LR + FEAT_CPA 编码实证与仿真/重写(3fed7cf)

x1 指令编码来自 LLVM AArch64InstrFormats.td,并用缓存词频实证(全部吻合):

| 指令 | 编码 | WeatherUI 数量 | 处理 |
|---|---|---|---|
| pacibsppc | 0xDAC1A7FE | 9346(+邻区 21701) | fwprep 与 kernel 双侧改写为 NOP |
| paciasppc | 0xDAC1A3FE | 0(A 键未用) | 同上 |
| autibsppc label | 0xF3A00000 base + imm16<<5 + 0x1F | 3327(+7964) | 同上 |
| retabsppc label | 0x55800000 base + imm16<<5 + 0x1F | ~2(其余为数据误报) | 仅 kernel 逐条仿真(16 固定位会误伤常量) |
| retabsppcr/retaasppcr | 0xD721FFE0 / 0xD721FBE0 + Rm | 0 | fwprep 改写为 RET + kernel |
| autiasppc(r)/171615 族 | bits15-13=100/101 的 0xDAC1xxxx | 0 | fwprep 改写为 NOP + kernel |
| addpt | 0x9A00200x 族 | 1707(+6376) | 仅 kernel 仿真(无 plain form) |
| maddpt/msubpt/subpt | 0x9B600000 / 0x9B608000 / 0xDA002000 族 | 少量 | 仅 kernel 仿真 |

- hint 空间 pacibsp(154)/autibsp(117): host 自带 PAuth(键已被 ikernel 关闭)原生执行即等效 NOP,不需处理。
- x1 使用模型: 序言 pacibsppc 签 LR,尾部 autibsppc #N + 普通 ret,tail-call 用 autibsppc + b。
- fwprep plainPauth 新增: 寄存器形 PAC*/AUT* SPPC(0xDAC18xxx/0xDAC1Axxx 且 Rd=11110)与 AUT* SPPC label 改写为 NOP; RET* SPPC 寄存器形改写为 RET。缓存已全量重制备(-patch-only 不做 plain 重写,必须走 prepareCache)。
- 连锁修正 4 条补丁(expect/sum 原来钉住 pacibsppc,重写后该词为 NOP): 0x18426657C、0x184614BFC、0x1842BE804、0x1C9D3CD0C; posterSnapshotProMax 替换序列首词 0xDAC1A7FE 改为 NOP(避免把会 trap 的指令写回缓存)。
- kernel isa_compat.cpp 新增 pauth_lr()(dyld 与程序代码逐条仿真)与 cpa()(ADDPT/SUBPT/MADDPT/MSUBPT,保留首操作数顶字节 tag); plain_forms.h 的 Lacks 增加 pauth_lr 字段,plain_form 覆盖寄存器形。
- 验证: go test 全绿(with-apfs.sh)、plainformtest 全绿、全量重制备 BUILD_OK/PATCH_OK、6 个代表站点字节逐一核对。

### 5.2 MTE 排查结论: 无需虚拟 MTE(2026-12-18)

对 x1 缓存 5 个采样区(WeatherUI 5.7MB、相邻框架 9.6MB、3 个系统库区共 3.8MB)按 LLVM 编码扫描全部 MTE 指令族(IRG/GMI/ADDG/SUBG/LDG/STG/ST2G/STZG/LDGM/STGM/STZGM)。代码区真实命中为 0;数据 blob 区出现十余个候选,上下文均为无结构随机数据(纹理/资源),非指令。结论: 24B156 固件用户态不用 MTE,isa_compat 不需要虚拟标签机制。

### 5.3 play/pause 静态反推最终结论: 定位必须走真机崩溃日志(2026-12-18)

本轮最后尝试(全部落空,原因已查清):
- WeatherUI 对 VFX(0x1b1bf2000..0x1b2bae000)与 MapsUI(0x1c7a71000..0x1c7c67000)的静态调用为 0(全镜像 bl 直方图 4.6 万条,跨镜像全部走 objc_msgSend/blraa 动态派发),旧崩溃链(#1911)在新缓存无法静态重建。
- WeatherConditionBackgroundManager 是纯 Swift 类: class_ro_t 无 baseMethodList(无 @objc 方法表),__METACLASS_DATA__/__IVARS__ 存在但不含方法;vtable 描述符在本构建中不用于方法派发。
- WeatherUI 无任何对 libswift_Concurrency 的直接调用(无 stub、无 GOT+blraa),async 方法全部经上下文里的 async 函数指针(blraa)间接进入。
- manager 方法簇(0x2035A9000..0x2035B1000)内跨镜像调用只有 objc_msgSend,无 VFX。

与上游一致(tiann/iDroid #1911 就是靠真机崩溃回溯拿到 pause 地址),剩余 2 处改由真机验证一步完成: 刷入含 31 条补丁的缓存 → Weather.app 触发动画 → 崩溃日志回溯帧直接给出新缓存 play/pause 地址。辅助工具 scripts/crash2addr.py: 输入崩溃帧地址,自动输出所属镜像、函数起始(pacibsppc 前扫)与指令上下文,已用已知地址验证。真机 runbook:
1. 用 wsl_build_patch.sh 制备的缓存刷入(当前 cache-test 已含 31 补丁+plain 重写);
2. 打开 Weather.app 任一含动态背景的页面,若 panic,取 ikernel/iOS crash log;
3. `python scripts/crash2addr.py crash.log` → WeatherUI 侧最外帧即 play/pause 所在函数;
4. 按旧补丁语义(play 入口 b 到 Mica 非 VFX play;pause completion 同步调用后返回)写两条补丁,重跑 wsl_build_patch.sh。

### 5.4 kernel NDK 真实编译验证: PASS;APK 已自产出(2026-12-18)

- 网络瓶颈解除: NDK r29(783MB) 经 dl.google.com 中国边缘节点 120.253.253.226(写入 hosts,永久生效) 5 分 38 秒下载完成,校验通过;hosts 修复同样覆盖 Android SDK 全部分发。
- **ikernel 真实 NDK 编译 PASS**: WSL + NDK r29 + cmake/ninja,`scripts/build.sh` 47/47 目标全绿并完成链接——阶段 C 的 PAuth_LR/CPA 仿真(isa_compat.cpp)与 plain_forms.h 首次通过真实 aarch64-linux-android 交叉编译,5.4 的本地替代验证(plainformtest 全绿 + g++ 语法检查)升级为真实编译验证。
- **APK 已自产出**: `build/apk/idroid.apk` 9.09MB,version 0.10-29-ge6c443a-dirty(31)。包含: libikernel.so(15MB,含全部 kernel 侧仿真) + libfwprep.so(8MB,含 proMaxCodePatches 31 条补丁 + plain 重写表,Go 交叉编译 GOOS=android)。JDK 21(华为镜像 1.4MB/s) + SDK cmdline-tools/platform-37.0/build-tools 37.0.0 全部就位。
- 未包含(需 macOS/Xcode 构建,不阻塞启动与崩溃定位): guest-audio(无声音)、guest-dns(iOS 内无 DNS)、guest-installer(无 IPA 安装)、guest-location、GPU 栈(CPU 渲染可选)。若需要可在真机上先用维护者 release APK 的对应组件补齐。
- 代理链备用就绪: 本机 xray + trojan us1 专线挂通(SOCKS 127.0.0.1:1080,证书钉扎 pinnedPeerCertSha256),实测 474KB/s;直连 Google 边缘节点(2.6MB/s)更快,未切换。us2/3/4 未配证书钉扎暂不可用。

待办:
- 真机验证(与阶段 B 剩余 2 处 play/pause 的崩溃回溯定位一起做): Pad 开 USB 调试 → adb install 本 APK → 本地 IPSW 首次制备 → Weather 触发动画 → scripts/grab-crash.sh + scripts/crash2addr.py 定位 play/pause。
