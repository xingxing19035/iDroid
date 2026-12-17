# iDroid 固件表（源自 tools/fwprep/install.go，逐字）

## 已支持的机型（firmwares map）——只有 4 个

| device 标识 | IPSW 大小(字节) | System 镜像 | System 大小 | Cryptex 镜像 | Cryptex 大小 | App cryptex | Device tree | DT 大小 |
|---|---|---|---|---|---|---|---|---|
| `iPhone14,7` (phoneDevice) | 11435790353 | `141-10327-223.dmg.aea` | 8388608000 | `141-09773-235.dmg.aea` | 2415919104 | — | `DeviceTree.d27ap.im4p` | 51568 |
| `Watch7,1` | 5578255034 | `141-08453-168.dmg.aea` | 5033164800 | — | 0 | — | `DeviceTree.n207sap.im4p` | 39613 |
| `MacBookAir10,1` (macDevice) | 25595954706 | `141-12228-174.dmg.aea` | 11274289152 | `141-12293-176.dmg.aea` | 2415919104 | `141-12233-179.dmg` (54525952) | `DeviceTree.j313ap.im4p` | 43208 |
| `iPad14,1` | 11076975641 | `141-10472-224.dmg.aea` | 8053063680 | `141-09336-234.dmg.aea` | 2415919104 | — | `DeviceTree.j310ap.im4p` | 40079 |

## 关键结论

1. **新增机型必须写入这张表**：IPSW 字节数、System/Cryptex 镜像文件名及其解压大小、device tree 文件名及大小，全部精确匹配。`localIPSW.openLocalIPSW()` 会校验 `size != fw.ipswSize` 直接报错。
2. **这些值来自 App 端 `FirmwareDownload.java` 与 `Device.java`**，需同步修改——客户端下载器按同样清单取文件。
3. phone 路径的镜像是 AEA 加密（`*.dmg.aea`），需对应 build 的 AEA key 解密；key 由 Apple 服务器按 build 提供。
4. `install` 有 `-device` 参数（默认 `phoneDevice`），所以"选机型"这个开关是存在的——但**机型必须已在 firmwares 表里**，且表外的固件无法准备。

## 适配 iPhone 18 Pro Max 需要填入的数据（iPhone19,2/19,3/19,7，A20 Pro，arm64e.x1）

需从 iOS 27.2.1（24B156）对应 IPSW 实测取得：
- IPSW 精确字节大小（约 13.7–14.2 GB，依 iPhone19,x 变体）
- System / Cryptex 的 `.dmg.aea` 文件名与解压后字节大小
- `DeviceTree.V64AP.im4p`（或 V64sAP）文件名与实际大小
- 各 AEA 镜像的解密 key
- 对应 dyld shared cache 的 UUID 与 subcache 布局

参考来源：ipsw.dev / ipsw.io（iPhone19,3 = V64AP, iPhone19,7 = V64sAP）、theapplewiki Keys 页面。
