// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

// The shared cache, prepared for a host that maps it itself. ikernel maps the cache at its
// unslid base (slide 0) and runs arm64e code with the pointer-authentication keys off, so a
// signed pointer is the plain pointer. This does once, in place, what the kernel and dyld
// would do at every boot:
//
//   - applies slide info v5 with slide 0: every chained rebase becomes the raw pointer
//     (regular: value_add + offset | high8 << 56; auth: value_add + offset, no signature);
//   - rewrites `mrs xN, tpidrro_el0` to `mov xN, x18` in executable mappings (Linux keeps
//     TPIDRRO_EL0 at zero; ikernel keeps the guest's thread pointer in x18, which Apple's
//     ABI leaves to the platform);
//   - rewrites the address-authentication instructions to their plain forms, and LDAPR to
//     LDAR for a host without RCpc (rewriteCode);
//   - and makes the code patches below.
//
// The rebases are not idempotent: a file is prepared once, from the firmware's own.

const (
	pageAttrNoRebase = 0xFFFF
	mrsTpidrroMask   = 0xFFFFFFE0
	mrsTpidrro       = 0xD53BD060
	movFromX18       = 0xAA1203E0
)

type codePatch struct {
	padCPU      bool   // CPU overlay target verified on the pad as well as the phone
	cpuSubcache string // when set, validate here and apply privately on the CPU only
	cpuApp      bool   // gate on the app's Metal device, not the window server's
	always      bool   // apply privately on iOS with or without a GPU (alwaysFile), with cpuSubcache
	phone       bool   // only on the known phone cache, plus the known pad if alsoPad
	alsoPad     bool   // the same target verified in padCacheUUID
	addr        uint64
	expect      []uint32
	words       []uint32
	sum         string // the SHA-256, in hex, of the bytes that words replaces
}

func branch(from, to uint64) uint32 { return 0x14000000 | uint32(((to-from)>>2)&0x3FFFFFF) }

// cbz64 is `cbz xN, to` at from (to within 1 MiB).
func cbz64(from uint64, n uint32, to uint64) uint32 {
	return 0xB4000000 | uint32(((to-from)>>2)&0x7FFFF)<<5 | n&0x1F
}

func adrpAdd(pc uint64, r uint32, addr uint64) (uint32, uint32) {
	d := uint32((addr >> 12) - (pc >> 12))
	return 0x90000000 | (d&3)<<29 | ((d>>2)&0x7ffff)<<5 | r,
		0x91000000 | uint32(addr&4095)<<10 | r<<5 | r
}

// Code patches, by unslid address (a patch already made is left; expect, where given, is
// what must be there otherwise, and so is what sum is of: the way to check the firmware's
// instructions without having them here). New ones go here; `fwprep cache -patch-only` adds them to
// a prepared cache.
var codePatches = []codePatch{
	// QuartzCore: no Metal device exists, so the window server composites in software.
	// CA::WindowServer::AccelServer::renderer() becomes a jump to Server::sw_renderer()
	// (the CPU renderer every server carries); render_update/render_surface take whatever
	// renderer() returns. (Where the GPU's host runs, ikernel undoes this at load:
	// kernel/loader.cpp.)
	{addr: 0x184301BB4, expect: []uint32{0xD503237F}, words: []uint32{branch(0x184301BB4, 0x1846713D8)}},
	// QuartzCore query_displays starts a five-second retry budget before
	// the first synchronous CASGetDisplays. At boot that call alone took
	// 30.6 s on a Pixel 6 and returned 0xfb294002 (server not ready).
	// chronod aborted before its first retry (#1847). Give the existing
	// retry loop 40 s: add x21, x19, x0, lsl #3 (start + 8 * five seconds).
	// The retry interval, success path and permanent errors stay the same.
	{addr: 0x1843D6800, sum: "8b3b581f56412ca9ec38b6012a149fedef4e60d9e607670a29d4c888a4babdca", words: []uint32{0x8B000E75}},
	// CAMetalContextCreate() waits 30 s for an IOAcceleratorES service: return NULL at once.
	{addr: 0x1846BA540, words: []uint32{0xD2800000, 0xD65F03C0}},
	// PencilKit: +[PKMetalResourceHandler sharedResourceHandlerWithDevice:] makes a handler
	// even for a nil device, and the handler's block then builds its compute pipelines from
	// functions a nil device never made: Metal aborts on "computeFunction must not be nil".
	// Without a GPU that is every app that shows PencilKit's canvas: opening a picture in
	// Files (Preview's markup) ends the app. The method is objc_direct: callers bl to it
	// with no selector, so x0 is the class and x1 the device (it retains x1, then
	// objc_opt_self's x0). Its pacibsp (a no-op with the keys off) becomes
	// cbz x1 to -[PKSelectionView editingInteractionConfiguration], whose body is
	// mov x0, #0; ret: no device, no handler. A device goes on as before, so where the GPU's
	// host runs nothing is put back.
	{addr: 0x1CADFADFC, expect: []uint32{0xD503237F}, words: []uint32{cbz64(0x1CADFADFC, 1, 0x1CAE33654)}},
	// CA::OGL::Context::push_surface asserts (ogl-context.cpp:1309) on a surface missing from
	// the context's lists; the software context's IOSurface wrapper never adds its surface
	// (the Metal one does), which ends backboardd at the app-to-home zoom. The not-found
	// branch adds it instead (mov x0, x21; mov x1, x20; bl Context::add_surface; b found).
	// Harmless where Metal runs: only a surface that used to assert goes this way.
	{addr: 0x18434F8C4, sum: "f783863af5fa4cb48aa0e3fcba49ef2d8018c10b258a43a90c3eccf467d8e7c6",
		words: []uint32{0xAA1503E0, 0xAA1403E1, 0x9402997F, branch(0x18434F8D0, 0x18434F8FC)}},
	// NeutrinoCore: -[NUDevice_iOS _newRendererWithOptions:error:] asserts "Software renderer
	// is unsupported" without a Metal device (SBRendererService: black wallpaper; widget
	// renderers). Its failing branch returns [[NUSoftwareRenderer alloc] initWithOptions:]
	// instead (a NURenderer over a software_renderer CIContext): adrp/ldr the class from the
	// superref at 0x1E16A4FF0, bl objc_alloc, mov x2, x19, bl initWithOptions:, b to the
	// Metal branch's tail.
	{addr: 0x1BFA6F470, sum: "ce774756cd4460c0715aaca6b741e78a0cf8531e26db1b27cf893ed8ec1a56c6",
		words: []uint32{0xB010E1A8, 0xF947F900, 0x941A8FDA, 0xAA1303E2, 0x94173010, branch(0x1BFA6F484, 0x1BFA6F44C)}},
	// CoreImage: -[CIContext initWithOptions:] without a Metal device falls back to the GL
	// context (nil on iOS 27): make it the CPU one (CI::SWContext) instead, and drop the nil
	// exit for "GLES 3 but no Metal".
	{addr: 0x1A59AD2A8, sum: "ea1794906f8138adfa4c443d8d0d618e1c5f49a2cbbfbe613433a9ff0e4beca6",
		words: []uint32{0x949AE3BA}}, // bl internalSWContextWithOptions:
	{addr: 0x1A59AD100, sum: "e6e0c83a03401f664e9075aeed341daf28fddc1292b8a5d2bb47827196dc7c65",
		words: []uint32{0xD503201F}}, // tbz -> nop
	// QuartzCore: what the window server tells the apps of its display. Bit 3 of its flags is
	// "extended colours", and CADisplay makes the gamut of it that UIKit's traits give: P3, or
	// sRGB. With the 8-bit framebuffer asked for (CAEnableDeepFramebuffer, data.go) the bit is
	// off, as it also chooses the framebuffer's format. But the display has the gamut
	// (HasExtendedColorDisplay; an iPad's too, whose cache has this QuartzCore at the same
	// addresses), and the firmware's pictures are thinned for it: 4,352 in 138 of iOS 27.2.1's
	// catalogues are there for P3 alone, and an app that asks for sRGB gets nil. Journal ends on
	// that as it opens. So the copy that is sent has the bit, and the server's own stays:
	// ldr x9, [x8, #688] (this word and the next in one); orr x9, x9, #8;
	// str x9, [x20, #8856]; nop.
	{addr: 0x1843DA054, sum: "8714623e3f17da9f3d6fa1091a8f07e2f3e8afef6ea551aee478ea6ac0fe2ecb",
		words: []uint32{0xF9415909, 0xB27D0129, 0xF9114E89, 0xD503201F}},
	// WebCore PlatformCALayer::contentsFormatForLayer: request standard
	// contents (mov w0, #1) for the software window server. With a P3 display
	// the web process otherwise paints b3a8 and w30r tiles that the software
	// compositor leaves blank even though links on the page work. Keep the
	// display gamut for UIKit assets and the GPU compositor's formats.
	{addr: 0x1A0687AC4, cpuSubcache: ".09", padCPU: true, sum: "3d086ff82ea1aca123d2ffba7a39a3b1fc80e502cc87552cc678999a2c44e7ec",
		words: []uint32{0x52800020}},
	// PosterBoard _imageForView: builds CARenderer options with a Metal command
	// queue. Without a device that queue is nil and NSDictionary raises (#1343).
	{addr: posterPC, cpuSubcache: ".36", sum: "b0231dcf2ed0a506533eed70b809c2644cbfa6f3719e1a3270c6dd7bf5f69915",
		words: posterSnapshot()},
	// _FBSSnapshot: request standard gamut (mov w2, #0 for
	// kCASnapshotFormatWideGamut), which it does not where the display has P3 (above). Neither
	// the software window server nor the GPU's gives a wide picture: the two-plane surface
	// ('b3a8') is left transparent, and PosterBoard keeps that as a wallpaper's preview. The
	// framebuffer has 8 bits a colour in any case.
	{addr: 0x1A88B49DC, phone: true, alsoPad: true, sum: "1e30ca8f9b771c2ac76d416391fe1abe6face628dbea9e76339411707d7e1252",
		words: []uint32{0x52800002}},
	// +[PUIImageOnDiskFormat defaultFormat]: use the framework's png
	// format. The software compositor cannot display ASTC snapshots.
	{addr: 0x1B409055C, cpuSubcache: ".13", sum: "bcd421e838a0c4da10dfe6fbc5722e0402ce81a3eac35dee0ded37210d008096",
		words: []uint32{branch(0x1B409055C, 0x1B40E8F5C)}},
	// PRSCodableImage: use UTTypePNG instead of UTTypeHEIC for a new bitmap.
	// HEVC encoding fails with -12782, leaving Settings with no image to decode: "Unable to
	// Save Wallpaper" from a photo, GPU or not. Same target in the iPad's cache.
	// adrp/add x8, UTTypePNG (0x1E0BDCCE0), before the existing load.
	{addr: 0x1C60B3DC0, cpuSubcache: ".17", always: true, padCPU: true, sum: "4eef8fc7e52ca4aff89ea1862559cc88a4908aee046a2c448b11deb7391ecec6",
		words: []uint32{0xB00D5948, 0x91338108}},
	// +[PFParallaxAssetResource saveImage:toURL:error:] (PhotosFormats): a poster made from a photo
	// archives its proxy image as HEIC, and HEVC encoding fails with -12782 here: "Unable to Save
	// Wallpaper". The function takes the HEIC type identifier from the framework's table of
	// constants and then uses it; the two words write the page and the offset of UTTypePNG
	// (0x1E0BDCCE0) into the same register in its place. The reader,
	// +newImageWithContentsOfURL:error:, makes its image source without a type. Same bytes in
	// the iPad's cache.
	{addr: 0x1B41A920C, cpuSubcache: ".13", always: true, padCPU: true, sum: "39e9f2c633039210f1a9ed75fe9b8232433a482b26be3fbf11b42dedd3c7b2a8",
		words: []uint32{0xF0165188, 0x91338108}},
	// PFFigEncodeCVPixelBufferToData and ...ToURL (PhotosFormats): the layer stack's matte and
	// background are encoded as HEIF with the 'hvc1' codec, which fails here (-12782, "Failed to
	// write layer stack"). Take the 'jpeg' codec constant (0x1E5AEA7A0, the one
	// PFFigJPEGDataFromImage uses) in place of 'hvc1' (0x1E5AEA800): add x8, x8, #0x7a0.
	{addr: 0x1B41B2820, cpuSubcache: ".13", always: true, padCPU: true, sum: "1239d82441fbff8dac609ced4f401f6f5aba694f4442a062fb46c0ca8a689db0",
		words: []uint32{0x911E8108}},
	{addr: 0x1B41B2640, cpuSubcache: ".13", always: true, padCPU: true, sum: "1239d82441fbff8dac609ced4f401f6f5aba694f4442a062fb46c0ca8a689db0",
		words: []uint32{0x911E8108}},
	// H264SW (24B156): a non-reference B picture can repeat the preceding reference's
	// frame_num in some streams. With gaps enabled, treating that as a full wrap fills
	// the reference list with missing pictures and turns subsequent frames green (#2139).
	// H.264 8.2.5.2 excludes both PrevRefFrameNum and its modular successor. For frames,
	// branch to the field path's equality check before the common successor check
	// (cbz w8, 0x2460E7C54). Genuine gaps still take the usual path.
	{addr: 0x2460E7C48, cpuSubcache: ".44", always: true, sum: "9b8402508b5fcaa482a2300aacc7bbe77762bd698de8c86b7de0ea0d67b7511c",
		words: []uint32{0x34000068}},
	// WeatherUI: WeatherConditionBackgroundModel.canShowAnimatedBackground
	// takes its disabled path. Weather keeps the gradient instead of submitting
	// a VFXLoadRequest. Removal requests still reach executeRequests: after
	// clearing pendingRequests, release the batch as for an empty queue.
	{addr: 0x204EF2CE0, cpuSubcache: ".28", cpuApp: true, sum: "c693e1a59039b59acf290d351674b8d49d6a2a0bd8383f90ef41b2c1e19295e6",
		words: []uint32{branch(0x204EF2CE0, 0x204EF2CF8)}},
	{addr: 0x204EB8A9C, cpuSubcache: ".28", cpuApp: true, sum: "6d2dac4a3f443bf3f00716095fc9b3f727c4d05a7c23a3dc9fb19eed7c73f78e",
		words: []uint32{branch(0x204EB8A9C, 0x204EB9110)}},
	// Even with no animation, Weather calls WeatherConditionBackgroundManager
	// pause at launch. Both play and pause force its lazy VFXScene, whose
	// ShaderCache passes the nil default Metal device to swift_getObjectType
	// (#1911). Use MicaBackgroundAnimation's non-VFX play. For pause, finish
	// synchronously: call the optional completion in x21 with its Swift
	// context (x19) in x20, then take the manager's usual return path.
	{addr: 0x2051E8F9C, cpuSubcache: ".28", cpuApp: true, sum: "b5b2271f7ac63bb3e8bda7bd86321f8f47e1f11565615786cc0eff39933d40fb",
		words: []uint32{branch(0x2051E8F9C, 0x2051EC290)}},
	{addr: 0x2051E9018, cpuSubcache: ".28", cpuApp: true, sum: "a20231b72d9e2596f8afb88225d3536fefd9c5d03073462ebd9d91c488213c55",
		words: []uint32{cbz64(0x2051E9018, 21, 0x2051E9050), 0xAA1303F4, 0xD63F02A0, branch(0x2051E9024, 0x2051E9050)}},
	// ChronoServices IconStore: HEVC encoding fails with -12782, leaving
	// chronod with empty temporary files to discard on every boot. Take
	// the PNG case for both the cache URL and the ImageIO destination.
	{addr: 0x18BFF7CAC, phone: true, sum: "149d00acb1a8ab810e3dc36ee798d2d806179a6107fb48c3524cada2f352decd",
		words: []uint32{branch(0x18BFF7CAC, 0x18BFF7D00)}},
	{addr: 0x18C07A738, phone: true, sum: "081d2d7226185a2c2cae462a82d5197c19ab6977f7db695a0c81d46897c05a09",
		words: []uint32{branch(0x18C07A738, 0x18C07A774)}},
	// SpringBoard (24B156): SBCreateSnapshotBelowWindowWithOptions puts
	// window.screen.displayConfiguration.name in its options. If there's no
	// name, the dictionary raises during the switcher's crossfade (#1811).
	// Return no image, as on buffer allocation failure, rather than guessing
	// which display to capture. The two sites are in the same subcache, so
	// applyCodePatches checks both before changing either.
	// Pair the stores of the first two keys and values (fp = sp + 0x3b0).
	// Load the display name and origin X keys from the same page in x11
	// and store them together, freeing four words after the name lookup.
	{addr: 0x227045778, phone: true, sum: "10c5a6548d1cbed0baaabd082601433c29beefa4e181d83cc31d2b08ef050d87",
		words: []uint32{0xA925ABA8, 0xA928DBA9, 0xF02087EB, 0xF945E16C,
			0xF946156D, 0xF940018C, 0xF94001AD, 0xA926B7AC}},
	// cbnz x25, continue; release the display configuration in x23,
	// clear x23 (the result) and join the tail that releases the surface in x22.
	{addr: 0x2270457B8, phone: true, sum: "e26ea49c68fc940479701a30b6461dce4be53b016e1445afb0df5e47c2106f55",
		words: []uint32{0xB5000099, branch(0x2270457BC, 0x22813F3C0) | 0x80000000,
			0xAA1F03F7, branch(0x2270457C4, 0x227045888)}},
	// SpringBoardHome's App Library normally uses Spotlight, whose
	// indexers are disabled in launchd.go. In _setupLibrary load the
	// SBHIconLibraryPredicateQueryEngine class from the 24B156 ObjC
	// class list (0x1E181BD08) to search the icon model locally.
	{addr: 0x1C5B15168, phone: true, sum: "b0c79a243ffeb5d6ee97e482931b92dfe3b5e0f526decef9d8d7066d70e32da5",
		words: []uint32{0xD00DE828, 0xF9468500}},
	{addr: layeredIconPC, phone: true, sum: "cbd3a71db7e0779fa7444a14bd29b2471c807d579adf0220b5f9013ff69ca85d",
		words: layeredIconCache()},
	// CMCapture (24B156): cameracaptured unconditionally calls FigCapturePreloadShaders on
	// startup, whose background block invokes PrewarmThreadSafeSBPs to dlopen Apple-ISP
	// VideoProcessor bundles (VIS, NRF, SDOF, Disparity, SmartStyle, CMImaging) and compile
	// thousands of unused compute pipelines through gpu-host during boot. Skip the call
	// (nop) while keeping the rest of the block so sDeferredShaderCacheCopySemaphore and
	// gShaderPreloadingCompleted still finish cleanly; shaders Camera2 actually uses compile
	// lazily when Camera opens.
	{addr: 0x1B0929CE8, phone: true, sum: "0c5825e6a2d28ff5a0950f788d54e955d6352bf5541c68fdc7a337a6100639c0",
		words: []uint32{0xD503201F}},
	// AirPlaySupport (24B156): AirPlay's real-time audio connection always registers with
	// rtPTPClockServer, which makes a CM8021ASClock on its first client. That needs the
	// kernel's IOTimeSync gPTP services, which ikernel does not have, so audio to a HomePod
	// never starts (-16060), even with forceAirPlay2NTP (airplay.go) timing the session
	// over NTP. Run the server on host time instead. In
	// rtPTPClockServer_registerClientInternal, server->clock (x20 + 0x10) becomes
	// CFRetain(CMClockGetHostTimeClock()) with no error: bl the stubs at 0x2300DDD40 and
	// 0x2300DD6D0, str x0, [x20, #0x10], mov w0, #0, then nop over the old call and its
	// error branch.
	{addr: 0x229366CC8, phone: true, sum: "317b8e10c436d1fbeeac46a1cafd61454a2065094bf7358c18f8dcdd6e0f1fcc",
		words: []uint32{branch(0x229366CC8, 0x2300DDD40) | 0x80000000, branch(0x229366CCC, 0x2300DD6D0) | 0x80000000,
			0xF9000A80, 0x52800000, 0xD503201F, 0xD503201F}},
	// Its snapshot (sub_229366A88) maps host time h and h + 1 s through
	// CM8021ASClockGetClockTimeForHostTime, which gives kCMTimeInvalid for any other clock.
	// Make both CMTimeMaximum(h, h) (the stub at 0x2300DE040, x0 = x1 = sp + 0x40): PTP time
	// is host time at rate 1. The grandmaster outputs stay zero and equal, so its retry loop
	// ends.
	{addr: 0x229366B18, phone: true, sum: "91022e14e8c56f352a3a5ba7648def667b8febcce5b0d53e3f737029dabafc4e",
		words: []uint32{0x910103E0}}, // add x0, sp, #0x40
	{addr: 0x229366B38, phone: true, sum: "7ea2dcc43a918c6b5740cb8103c81f68b8f4d4a588f63c84371eb715408678a9",
		words: []uint32{branch(0x229366B38, 0x2300DE040) | 0x80000000, 0x910103E0}},
	{addr: 0x229366B5C, phone: true, sum: "27b44ae046e4fe6856c456d0d2b573ccbbb3e71ba58c0e4327f5a2fbd26ac7d3",
		words: []uint32{branch(0x229366B5C, 0x2300DE040) | 0x80000000}},
}

const posterPC = 0x222D56470

// 24B156 PBFHomeScreenPreviewImageBuilder holds the view in x24, its scale in
// d8 and its pixel dimensions in d9/d10. Draw its layer into a UIKit bitmap
// at that scale. Hand the retained UIImage in x28 to the usual return path.
// API names and calling conventions from UIKit, QuartzCore and the arm64 ABI.
func posterSnapshot() []uint32 {
	var w []uint32
	pc := func() uint64 { return posterPC + 4*uint64(len(w)) }
	emit := func(words ...uint32) { w = append(w, words...) }
	addr := func(r uint32, a uint64) { emit(adrpAdd(pc(), r, a)) }
	call := func(a uint64) {
		if delta := int64(a - pc()); delta >= -1<<27 && delta < 1<<27 {
			emit(branch(pc(), a) | 0x80000000)
		} else {
			addr(16, a)
			emit(0xd63f0200) // blr x16
		}
	}
	emit(0x1E681920, 0x1E681941, 0x1E604102, 0x52800000) // d9/d8, d10/d8, d8, NO
	call(0x184AE2858)                                    // UIGraphicsBeginImageContextWithOptions
	call(0x1847FD4B8)                                    // UIGraphicsGetCurrentContext
	emit(0xAA0003F3, 0xAA1803E0)                         // save context, view
	call(0x228006900)                                    // layer
	emit(0xAA1303E2)
	addr(1, 0x1F54430A6) // renderInContext:
	call(0x228000800)    // objc_msgSend
	call(0x184AE2860)    // UIGraphicsGetImageFromCurrentImageContext
	call(0x22813F330)    // objc_claimAutoreleasedReturnValue
	emit(0xAA0003FC)
	call(0x1849505FC) // UIGraphicsEndImageContext
	call(0x22813F3D0) // objc_release_x24
	emit(branch(pc(), 0x222D566B4))
	return w
}

const layeredIconPC = 0x1C2059ED8

// 24B156 ISShouldSkipCacheForIcon normally excludes all ISLayeredIcon
// images. The calendar includes the rendered date in its cache key and
// the clock hands are drawn separately. Keep the existing exclusions for
// Siri and other layered icons. Class, selector and type names are from
// the iPhone cache's Objective-C metadata and constant strings.
func layeredIconCache() []uint32 {
	var w []uint32
	pc := func() uint64 { return layeredIconPC + 4*uint64(len(w)) }
	emit := func(words ...uint32) { w = append(w, words...) }
	call := func(a uint64) { emit(branch(pc(), a) | 0x80000000) }

	emit(0xAA1303E0)                                   // x19 holds the icon
	call(0x1C81195B0)                                  // objc_opt_class
	emit(adrpAdd(pc(), 8, 0x1EE7F8470))                // ISLayeredIcon
	emit(0xEB08001F)                                   // cmp x0, x8
	emit(0x54000001 | uint32((0x1C2059F38-pc())/4)<<5) // b.ne: use cache
	emit(0xAA1303E0)
	emit(adrpAdd(pc(), 1, 0x1F62AE070)) // typeIdentifier
	call(0x1C8000800)                   // objc_msgSend
	call(0x1C81194C0)                   // objc_claimAutoreleasedReturnValue
	emit(0xAA0003F4)                    // x20 is released by the existing tail
	emit(cbz64(pc(), 20, 0x1C2059F40))  // no type: skip cache
	emit(adrpAdd(pc(), 2, 0x1E6F8A180)) // com.apple.application-icon.clock.base
	call(0x1C80023B0)                   // compare:
	emit(cbz64(pc(), 0, 0x1C2059F2C))   // equal: skip the second comparison
	emit(0xAA1403E0)
	emit(adrpAdd(pc(), 2, 0x1E8640E68)) // com.apple.application-icon.calendar.base
	call(0x1C80023B0)
	emit(0xF100001F, 0x1A9F07F5) // cmp x0, #0; cset w21, ne
	emit(branch(pc(), 0x1C2059F44))
	return w
}

var le = binary.LittleEndian

type mapping struct {
	addr, size, foff, sfoff, sfsize uint64
	initp                           uint32
}

// mappingTable is a cache's mapping table: count entries of entrySize bytes at off.
// The header's fields are the file's, so the table must be in the file to be read.
func mappingTable(b []byte, offPos, countPos, entrySize int) (uint32, uint32, error) {
	if len(b) < countPos+4 {
		return 0, 0, fmt.Errorf("cache header is too short")
	}
	off, count := le.Uint32(b[offPos:]), le.Uint32(b[countPos:])
	if uint64(off)+uint64(count)*uint64(entrySize) > uint64(len(b)) {
		return 0, 0, fmt.Errorf("mapping table out of range: %d entries at %#x in %d bytes", count, off, len(b))
	}
	return off, count, nil
}

// inFile says whether a mapping's contents and slide info are in the cache file b.
func (m mapping) inFile(b []byte) bool {
	return m.foff <= uint64(len(b)) && m.size <= uint64(len(b))-m.foff &&
		(m.sfsize == 0 || (m.sfoff <= uint64(len(b)) && m.sfsize <= uint64(len(b))-m.sfoff))
}

func slideMappings(b []byte) ([]mapping, error) {
	off, count, err := mappingTable(b, 0x138, 0x13c, 56)
	if err != nil || off == 0 {
		return nil, err
	}
	var out []mapping
	for i := uint32(0); i < count; i++ {
		p := b[off+i*56:]
		m := mapping{addr: le.Uint64(p), size: le.Uint64(p[8:]), foff: le.Uint64(p[16:]),
			sfoff: le.Uint64(p[24:]), sfsize: le.Uint64(p[32:]), initp: le.Uint32(p[52:])}
		if !m.inFile(b) {
			return nil, fmt.Errorf("cache mapping %d (at %#x) is out of range", i, m.addr)
		}
		out = append(out, m)
	}
	return out, nil
}

func plainMappings(b []byte) ([]mapping, error) {
	off, count, err := mappingTable(b, 0x10, 0x14, 32)
	if err != nil {
		return nil, err
	}
	var out []mapping
	for i := uint32(0); i < count; i++ {
		p := b[off+i*32:]
		m := mapping{addr: le.Uint64(p), size: le.Uint64(p[8:]), foff: le.Uint64(p[16:]), initp: le.Uint32(p[28:])}
		if !m.inFile(b) {
			return nil, fmt.Errorf("cache mapping %d (at %#x) is out of range", i, m.addr)
		}
		out = append(out, m)
	}
	return out, nil
}

func applySlideV5(b []byte, m mapping) (int, error) {
	if m.sfoff > uint64(len(b)) {
		return 0, fmt.Errorf("slide info out of range (mapping at %#x)", m.addr)
	}
	s := b[m.sfoff:]
	if len(s) < 24 {
		return 0, fmt.Errorf("short slide info (mapping at %#x)", m.addr)
	}
	version, pageSize, count := le.Uint32(s), le.Uint32(s[4:]), le.Uint32(s[8:])
	if version != 5 {
		return 0, fmt.Errorf("slide info v%d not handled (mapping at %#x)", version, m.addr)
	}
	if uint64(count)*2+24 > uint64(len(s)) {
		return 0, fmt.Errorf("slide info page table out of range (mapping at %#x)", m.addr)
	}
	valueAdd := le.Uint64(s[16:])
	fixed := 0
	for page := uint32(0); page < count; page++ {
		start := le.Uint16(s[24+page*2:])
		if start == pageAttrNoRebase {
			continue
		}
		loc := m.foff + uint64(page)*uint64(pageSize) + uint64(start)
		for {
			if loc > uint64(len(b)) || uint64(len(b))-loc < 8 {
				return fixed, fmt.Errorf("rebase chain out of range (mapping at %#x)", m.addr)
			}
			raw := le.Uint64(b[loc:])
			offset := raw & (1<<34 - 1)
			next := (raw >> 52) & 0x7FF
			var value uint64
			if raw>>63 != 0 {
				value = valueAdd + offset
			} else {
				value = (valueAdd + offset) | ((raw>>34)&0xFF)<<56
			}
			le.PutUint64(b[loc:], value)
			fixed++
			if next == 0 {
				break
			}
			loc += next * 8
		}
	}
	return fixed, nil
}

func rewriteTpidrro(b []byte, m mapping) int {
	n := 0
	for off := m.foff; off+4 <= m.foff+m.size; off += 4 {
		if w := le.Uint32(b[off:]); w&mrsTpidrroMask == mrsTpidrro {
			le.PutUint32(b[off:], movFromX18|(w&0x1F))
			n++
		}
	}
	return n
}

// With the address keys off (ikernel turns them off on a host that has them) an
// authenticated branch is the plain branch, a PAC/AUT leaves its register alone and LDRAA
// is a load from the unsigned address. A host without PAuth traps on each of them (ikernel
// then does it in software: kernel/isa_compat.cpp), and the cache has some 34 million of
// them, one in most functions' return: so they become their plain forms here, on every
// host. XPACD becomes a NOP too: the data pointers it strips were never signed (a canonical
// user address has nothing where the signature would be), and dyld4 strips one in each
// step of its loader lists (AuthenticatedValue). PACGA (a keyed hash: there is no plain
// form, and the key is ikernel's, drawn at each boot: ikernel rewrites a PACGA that traps
// to a branch into a stub of its own, docs/pacga.md), LDRAA whose offset no LDR takes and
// FJCVTZS are left; so is code outside the cache (dyld itself, the programs).
// Two more are rewritten only for a host without PAuth (Options.NoPauth), where each is a
// trap and ikernel does in software exactly what the plain form does; a host with PAuth
// runs them as they are. XPACI becomes a NOP: the compiler strips a code pointer to check
// it before a tail call. And the stubs between the images lose their BRAA (rewriteStubs).
// LDAPR (RCpc, Armv8.3) becomes LDAR, whose ordering is stronger, only for a host without
// RCpc (Options.Ldar): on one that has it LDAR would be the slower. The cache has some
// 166,000 of them.
// A host without LSE2 (Options.NoLse2) gets one check in each copy of objc_msgSend: see
// emptySlotCheck.
// PACGA is what the libraries check their own data with (libobjc's method caches,
// CoreFoundation's objects): one function stores the code, another makes it again from the same
// values and traps where it differs. How a processor computes it is its own affair, and the core
// types of some chips do not agree on it (pacga_linux_arm64.go): a thread that went on on another
// core found its data damaged. For such a host alone (Options.SoftPacga) it becomes a UDF, which
// no core runs and whose number names its registers: ikernel computes the code, with a key of its
// own, as it does where the processor has no PACGA (kernel/isa_compat.cpp).
// Only instruction sections are looked at: the cache's executable mappings also hold
// strings and constants, which a pattern of 19 fixed bits would match now and then.
const (
	machMagic64    = 0xFEEDFACF
	cpuTypeArm64   = 0x0100000C
	lcSegment64    = 0x19
	lcIDDylib      = 0xD
	sectInstrPure  = 0x80000000
	sectInstrSome  = 0x00000400
	insnNop        = 0xD503201F
	insnRet        = 0xD65F03C0
	insnRetaa      = 0xD65F0BFF
	insnRetab      = 0xD65F0FFF
	insnBr         = 0xD61F0000 // BLR: | 1<<21
	authBranchMask = 0xFFDFF800
	authBranchReg  = 0xD71F0800 // BRAA/BRAB/BLRAA/BLRAB Xn, Xm
	authBranchZero = 0xD61F0800 // BRAAZ/BRABZ/BLRAAZ/BLRABZ Xn (Rm = 31)
	pacAutMask     = 0xFFFFE000
	pacAut         = 0xDAC10000 // PACIA..AUTDB Xd, Xn
	pacAutZero     = 0xDAC12000 // PACIZA..AUTDZB Xd (Rn = 31)
	xpacdMask      = 0xFFFFFFE0
	xpacd          = 0xDAC147E0 // XPACD Xd
	xpaci          = 0xDAC143E0 // XPACI Xd
	stubLoad       = 0xF9400230 // LDR X16, [X17]
	stubBranch     = 0xD71F0A11 // BRAA X16, X17
	ldraaMask      = 0xFF200400
	ldraa          = 0xF8200400 // LDRAA/LDRAB Xt, [Xn, #imm]{!}
	ldrUnsignedOff = 0xF9400000 // LDR Xt, [Xn, #imm12*8]
	ldurUnscaled   = 0xF8400000 // LDUR Xt, [Xn, #imm9]
	ldrPreIndex    = 0xF8400C00 // LDR Xt, [Xn, #imm9]!
	ldaprMask      = 0x3FFFFC00
	ldapr          = 0x38BFC000 // LDAPR{B,H} Wt/Xt, [Xn] (size in bits 31:30)
	ldar           = 0x08DFFC00 // LDAR{B,H} Wt/Xt, [Xn]
	bucketLoad     = 0xA8FF25B1 // LDP X17, X9, [X13], #-16
	bucketCompare  = 0xEB01013F // CMP X9, X1
	bucketSign     = 0xCA01014A // EOR X10, X10, X1
	branchCondMask = 0xFF00001F
	branchNE       = 0x54000001 // B.NE label
	cbzX9          = 0xB4000009 // CBZ X9, label
	pacgaMask      = 0xFFE0FC00
	pacga          = 0x9AC03000 // PACGA Xd, Xn, Xm|SP
	udfPacga       = 0x00008000 // UDF #(1<<15 | m<<10 | n<<5 | d): PACGA for ikernel to do
	// FEAT_PAuth_LR (arm64e.x1) signs and authenticates the program counter with the SPC
	// key: PAC* SPPC at a function's entry, AUT* SPPC after its calls, RET* SPPC for its
	// returns. No host implements the extension, and with the address keys off they are
	// no-ops and an authenticated return is plain RET: the same plain forms as above. The
	// register forms' only variable fields are their registers, so their rewrite cannot
	// hit a constant; the label form of RET* SPPC, whose 16 fixed bits a constant can
	// carry, is left to ikernel (kernel/isa_compat.cpp: pauth_lr), for the compilers
	// barely use it: they end in AUT* SPPC and a plain RET.
	ppcFixedMask   = 0xFFFFE000 // bits31-13 (the family's bits15-13 are 100 or 101)
	ppcFixed       = 0xDAC18000 // PACNBIA(S)PPC, PACIA/B171615, AUTIA/B SPPCR
	ppcFixedHi     = 0xDAC1A000 // PACIA/B SPPC, AUTIA/B171615
	ppcPcRelMask   = 0xFFE0001F // bits31-21, with Rd = 11111
	autiasppcPcRel = 0xF380001F // AUTIASPPC label
	autibsppcPcRel = 0xF3A0001F // AUTIBSPPC label
	retSppcrMask   = 0xFFFFFFE0
	retaasppcr     = 0xD721FBE0 // RETAASPPC Rm
	retabsppcr     = 0xD721FFE0 // RETBSPPC Rm
)

// emptySlotCheck is what the word at off becomes on a host without LSE2, or 0 where it stays.
// A method cache's entry is 16 bytes, the method's address and its selector. libobjc fills an
// empty one with a single STP, and objc_msgSend and its kin read it with a single LDP, with no
// lock: that needs the 16 bytes to be seen whole, which only LSE2 (Armv8.4) promises. Without
// it the new selector can be read with the old address, 0, and the call jumps there.
//
//	    ldp  x17, x9, [x13], #-16
//	    cmp  x9, x1
//	    b.ne next
//	hit: eor x10, x10, x1    <- becomes cbz x17, miss
//	    ...
//	next: cbz x9, miss
//
// The EOR is the first half of the value that checks the address's signature. Those checks are
// in their plain forms (plainPauth), so nothing uses it. The function's second loop branches
// back to hit, so one check does for both. An address read with no selector goes to miss as it
// is, and _cache_getImp has such a check of its own. start and end are the section's.
func emptySlotCheck(b []byte, off, start, end uint64) uint32 {
	if le.Uint32(b[off:]) != bucketSign || off < start+12 ||
		le.Uint32(b[off-12:]) != bucketLoad || le.Uint32(b[off-8:]) != bucketCompare {
		return 0
	}
	target := func(at uint64, w uint32) uint64 { return at + uint64(int64(int32(w<<8)>>13)*4) } // imm19
	bne := le.Uint32(b[off-4:])
	if bne&branchCondMask != branchNE {
		return 0
	}
	next := target(off-4, bne)
	if next < start || next+4 > end {
		return 0
	}
	cbz := le.Uint32(b[next:])
	if cbz&branchCondMask != cbzX9 {
		return 0
	}
	return cbz64(off, 17, target(next, cbz))
}

// plainLdapr is LDAPR's LDAR, or 0 where w is no LDAPR.
func plainLdapr(w uint32) uint32 {
	if w&ldaprMask != ldapr {
		return 0
	}
	return ldar | w&0xC00003FF
}

// softPacga is the UDF that stands for w, or 0 where w is no PACGA.
func softPacga(w uint32) uint32 {
	if w&pacgaMask != pacga {
		return 0
	}
	return udfPacga | (w>>16&0x1F)<<10 | w&0x3FF
}

// plainPauth is w's plain form, or 0 where w is none of the rewritten ones.
func plainPauth(w uint32) uint32 {
	switch {
	case w == insnRetaa || w == insnRetab:
		return insnRet
	case w&authBranchMask == authBranchReg,
		w&authBranchMask == authBranchZero && w&0x1F == 0x1F:
		return insnBr | w&(1<<21) | w&(0x1F<<5)
	case w&pacAutMask == pacAut,
		w&pacAutMask == pacAutZero && (w>>5)&0x1F == 0x1F,
		w&xpacdMask == xpacd:
		return insnNop
	case w&ldraaMask == ldraa:
		rn, rt := (w>>5)&0x1F, w&0x1F
		off := (int32((w>>12)&0x1FF) - int32((w>>13)&0x200)) * 8 // S:imm9, signed, in bytes
		switch {
		case w&(1<<11) != 0: // pre-index, written back
			if rn == rt || off < -256 || off > 255 {
				return 0
			}
			return ldrPreIndex | uint32(off)&0x1FF<<12 | rn<<5 | rt
		case off >= 0:
			return ldrUnsignedOff | uint32(off/8)<<10 | rn<<5 | rt
		case off >= -256:
			return ldurUnscaled | uint32(off)&0x1FF<<12 | rn<<5 | rt
		}
	case (w&ppcFixedMask == ppcFixed || w&ppcFixedMask == ppcFixedHi) && w&0x1F == 0x1E:
		return insnNop
	case w&ppcPcRelMask == autiasppcPcRel,
		w&ppcPcRelMask == autibsppcPcRel:
		return insnNop
	case w&retSppcrMask == retaasppcr,
		w&retSppcrMask == retabsppcr:
		return insnRet
	}
	return 0
}

// Images whose code checks itself: corecrypto's FIPS self-test at start-up hashes its own
// __TEXT and fails on any change to it (launchd then stops the boot).
var codeKeep = map[string]bool{"/usr/lib/system/libcorecrypto.dylib": true}

// rewriteStubs rewrites the stubs of an executable mapping that holds no image. A call
// from one image to another goes through a stub, which loads the target from the caller's
// __auth_got and ends in BRAA X16, X17; the cache moves the stubs out of the images into
// mappings of their own, with no Mach-O header and so no section to tell code from data.
// Only the stub's last two instructions together are matched (64 fixed bits).
func rewriteStubs(b []byte, m mapping) int {
	n := 0
	for off, end := m.foff, m.foff+m.size; off+8 <= end; off += 4 {
		if le.Uint32(b[off:]) == stubLoad && le.Uint32(b[off+4:]) == stubBranch {
			le.PutUint32(b[off+4:], plainPauth(stubBranch))
			n++
		}
	}
	return n
}

// rewriteCode rewrites the instruction sections of the images whose Mach-O header lies in
// the executable mapping m (an image's __TEXT, header first, is in one mapping), and for
// a host without PAuth the stubs of a mapping without any.
func rewriteCode(b []byte, m mapping, o Options) int {
	n, images := 0, 0
	end := m.foff + m.size
	for h := m.foff; h+32 <= end; h += 0x1000 {
		if le.Uint32(b[h:]) == machMagic64 && le.Uint32(b[h+4:]) == cpuTypeArm64 {
			images++
			n += rewriteImage(b, m, h, o)
		}
	}
	if images == 0 && o.NoPauth {
		n += rewriteStubs(b, m)
	}
	return n
}

// rewriteImage rewrites the instruction sections, as far as they lie in m, of the image whose
// Mach-O header is at h in the file.
func rewriteImage(b []byte, m mapping, h uint64, o Options) int {
	n, end := 0, m.foff+m.size
	ncmds, cmdsEnd := le.Uint32(b[h+16:]), h+32+uint64(le.Uint32(b[h+20:]))
	if cmdsEnd > end {
		return 0
	}
	// The load commands: (offset, cmd, size) of each that fits.
	var cmds [][3]uint64
	for i, lc := uint32(0), h+32; i < ncmds && lc+8 <= cmdsEnd; i++ {
		cmd, size := le.Uint32(b[lc:]), uint64(le.Uint32(b[lc+4:]))
		if size < 8 || lc+size > cmdsEnd {
			break
		}
		cmds = append(cmds, [3]uint64{lc, uint64(cmd), size})
		lc += size
	}
	if codeKeep[installName(b, cmds)] {
		return 0
	}
	for _, c := range cmds {
		lc, size := c[0], c[2]
		if c[1] != lcSegment64 || size < 72 {
			continue
		}
		nsects := uint64(le.Uint32(b[lc+64:]))
		for s := lc + 72; s+80 <= lc+size && nsects > 0; s, nsects = s+80, nsects-1 {
			addr, ssize, flags := le.Uint64(b[s+32:]), le.Uint64(b[s+40:]), le.Uint32(b[s+64:])
			if flags&(sectInstrPure|sectInstrSome) == 0 || addr < m.addr || addr+ssize > m.addr+m.size {
				continue
			}
			from := m.foff + addr - m.addr
			for off := from; off+4 <= from+ssize; off += 4 {
				w := le.Uint32(b[off:])
				p := plainPauth(w)
				if p == 0 && o.NoPauth && w&xpacdMask == xpaci {
					p = insnNop
				}
				if p == 0 && o.Ldar {
					p = plainLdapr(w)
				}
				if p == 0 && o.NoLse2 {
					p = emptySlotCheck(b, off, from, from+ssize)
				}
				if p == 0 && o.SoftPacga {
					p = softPacga(w)
				}
				if p != 0 {
					le.PutUint32(b[off:], p)
					n++
				}
			}
		}
	}
	return n
}

// installName is the image's LC_ID_DYLIB name, or "".
func installName(b []byte, cmds [][3]uint64) string {
	for _, c := range cmds {
		lc, size := c[0], c[2]
		if c[1] != lcIDDylib || size < 24 {
			continue
		}
		at := uint64(le.Uint32(b[lc+8:]))
		if at >= size {
			return ""
		}
		name := b[lc+at : lc+size]
		if i := bytes.IndexByte(name, 0); i >= 0 {
			name = name[:i]
		}
		return string(name)
	}
	return ""
}

// The same two patches for the QuartzCore of watchOS 27.2 (24S118, Watch7,1). The words this
// list replaces are kept beside the cache (restoreFile), and ikernel puts them back at load
// where the GPU's host runs (kernel/loader.cpp).
var watchCodePatches = []codePatch{
	// The window server's two (windowServerPatches below counts them).
	{addr: 0x183ACA964, expect: []uint32{0xD503237F}, words: []uint32{branch(0x183ACA964, 0x183DB7730)}},
	{addr: 0x183E08B14, words: []uint32{0xD2800000, 0xD65F03C0}},
	// NanoTimeKit: without a Metal device every face is unavailable (NTKFaceStyleIsAvailable
	// asks NTKGPUIsEnabled first), and the face gallery's loading is not written for that: a
	// bundle's default face is nil, an array is made of its options, and ClockFace ends on
	// the exception, again at each start, a few seconds apart, so the face flickers. The block
	// that loads one bundle's gallery faces (-[NTKFacesBundleArrayGalleryCollection
	// loadFaces]'s) returns at once: the gallery is empty where no face could be added
	// anyway.
	{addr: 0x1C3C03CFC, expect: []uint32{0xD503237F}, words: []uint32{0xD65F03C0}},
}

// macOS 27.2.1 (26B131, MacBookAir10,1): libsystem_malloc's xzone pointer-range reservation
// probes a fixed 40-bit address (0x7180000000 + 24 GiB), where 39-bit Android hosts map
// Bionic/linker64/stack, so fixed mach_vm_map returns KERN_NO_SPACE (3). Clearing the
// strict-abort flag lets libmalloc take its built-in fallback cleanly. Unlike
// watchCodePatches, this patch is required with and without a GPU and is never restored.
var macCodePatches = []codePatch{
	{addr: 0x181E8C00C, expect: []uint32{0x39556108}, words: []uint32{0x52800008}},
}

// The iPhone 18 Pro Max (iPhone19,3) cache: iOS 27.2.1 (24B156), the first
// arm64e.x1 firmware. Its main file is dyld_shared_cache_arm64e_x1 and this is
// the uuid in its header (offset 0x58), in the file's byte order as the ids
// above are (as a UUID string: EBD3695D-64D9-C93D-90F5-5C3E0A5D6A7B). Every
// subcache (.01-.79) has a uuid of its own; the main file's identifies the set.
const proMaxCacheUUID = "5d69d3ebd9643dc990f55c3e0a5d6a7b"

// PosterBoard -[PBFHomeScreenPreviewImageBuilder _imageForView:] (24B156 arm64e.x1,
// x2 = the view at entry). This build renders the view's layer into an IOSurface through
// a Metal texture and CARenderer; without a Metal device the command queue is nil. Draw
// the layer into a UIKit bitmap instead, as posterSnapshot does for the arm64e cache:
// layer = [view layer]; scale = [layer contentsScale]; size = [layer bounds].size;
// UIGraphicsBeginImageContextWithOptions(size, NO, scale); ctx = last entry of UIKit's
// context stack (_GetContextStack); [layer renderInContext:ctx]; ui =
// UIGraphicsGetImageFromCurrentImageContext(); retain it into x28; end the context; join
// the epilogue at 0x220CA1E3C (mov x0, x28; restore; b objc_autoreleaseReturnValue).
func posterSnapshotProMax() []uint32 {
	const epilogue = 0x220CA1E3C
	// The original prologue (stack frame 0xd0, stack canary at sp + 0x48), kept so the
	// epilogue's canary check and register restores match. The entry's pacibsppc is a
	// NOP by now (plainPauth), and stays one: writing the signed form back would trap.
	w := []uint32{insnNop, 0xD10343FF, 0x6D052BEB, 0x6D0623E9, 0xA9076FFC, 0xA90867FA,
		0xA9095FF8, 0xA90A57F6, 0xA90B4FF4, 0xA90C7BFD, 0x910303FD, 0x9023AA88, 0xF940A508,
		0xF9400108, 0xF90027E8}
	pc := func() uint64 { return posterPCProMax + 4*uint64(len(w)) }
	emit := func(words ...uint32) { w = append(w, words...) }
	mov := func(d, m uint32) { emit(0xAA0003E0 | m<<16 | d) }
	bl := func(a uint64) { emit(branch(pc(), a) | 0x80000000) }
	longBl := func(a uint64) {
		ad, add := adrpAdd(pc(), 16, a)
		emit(ad, add, 0xD63F0200)
	}
	mov(24, 2)       // x24 = view
	mov(0, 24)
	bl(0x220005560)  // [view layer]
	mov(19, 0)       // x19 = layer
	bl(0x22000BE80)  // [layer contentsScale] -> d0
	emit(0x1E604008) // fmov d8, d0
	mov(0, 19)
	bl(0x220002300) // [layer bounds] -> d0..d3
	emit(0x1E604049, 0x1E60406A, 0x1E604120, 0x1E604141, 0x1E604102) // d9=w, d10=h, d0=w, d1=h, d2=scale
	emit(0x52800000, 0x52800001)                                     // w0 = NO, w1 = 0
	longBl(0x1848A0584) // UIGraphicsBeginImageContextWithOptions
	emit(0x52800000)
	longBl(0x18475553C) // _GetContextStack(0)
	// ctx = stack[count - 1] (entries of 0x18 from stack + 8)
	emit(0xB9400008, 0x71000508, 0x91002009, 0x5280030A, 0x9BAA7D08, 0xF8686920)
	mov(2, 0)
	mov(0, 19)
	bl(0x220013AC0) // [layer renderInContext:ctx]
	emit(0x52800000)
	longBl(0x1848A0FAC) // UIGraphicsGetImageFromCurrentImageContext
	mov(19, 0)
	longBl(0x1804069E4) // objc_retain(image)
	mov(28, 0)          // x28 = retained UIImage
	longBl(0x1848A113C) // UIGraphicsEndImageContext
	emit(branch(pc(), epilogue))
	return w
}

const posterPCProMax = 0x220CA1B4C

// The arm64e.x1 cache's own patches, re-authored against the 24B156 iPhone19,3
// cache (arm64e.x1 code differs: pacibsp/paciasp become pacibsppc/paciasppc,
// retaa becomes retabsppc/retabsppcr, pointer adds may be addpt/subpt). First
// batch: the window-server software renderer redirect and the Metal-free
// boot fixes that do not depend on constant-pool addresses of the old cache.
var proMaxCodePatches = []codePatch{
	// QuartzCore CA::WindowServer::AccelServer::renderer() (24B156 x1). No Metal
	// device exists, so the server renders in software: renderer() becomes a
	// jump to CA::WindowServer::Server::sw_renderer() (0x1845CCBBC), the CPU
	// renderer every server carries; render_update/render_surface take whatever
	// renderer() returns. (Old cache: 0x184301BB4 -> 0x1846713D8.) The entry's
	// pacibsppc is a NOP by now (plainPauth), which is what the patch expects.
	{addr: 0x18426657C, expect: []uint32{insnNop}, words: []uint32{branch(0x18426657C, 0x1845CCBBC)}},
	// QuartzCore query_displays: starts a five-second retry budget before the
	// first synchronous CASGetDisplays (add x21, x0, x19 = now + 5 s). Give the
	// loop 40 s: add x21, x19, x0, lsl #3. The old cache had the same word
	// (0x8B130015) at 0x1843D6800 and the same replacement.
	{addr: 0x184339744, sum: "8b3b581f56412ca9ec38b6012a149fedef4e60d9e607670a29d4c888a4babdca", words: []uint32{0x8B000E75}},
	// CAMetalContextCreate() waits 30 s for an IOAcceleratorES service without
	// a GPU: return NULL at once (mov x0, #0; ret). The entry's pacibsppc is a
	// NOP by now (plainPauth): the sum is over the rewritten words.
	{addr: 0x184614BFC, sum: "88d80f7b2911f06874fd0a826e8b3fad222c3582edd1bcb142fe5f74f6bed796", words: []uint32{0xD2800000, 0xD65F03C0}},
	// PencilKit +[PKMetalResourceHandler sharedResourceHandlerWithDevice:]
	// makes a handler even for a nil device, and its block then builds compute
	// pipelines from a nil device (Metal aborts "computeFunction must not be
	// nil"): every app that shows PencilKit's canvas dies (Preview markup in
	// Files). objc_direct: x0 is the class and x1 the device. Its pacibsppc
	// (a NOP by now, plainPauth) becomes cbz x1 to
	// -[PKSelectionView editingInteractionConfiguration]
	// (0x1C9D74820, mov x0, #0; ret): no device, no handler; a device goes on
	// as before. (Old cache: 0x1CADFADFC -> 0x1CAE33654.)
	{addr: 0x1C9D3CD0C, expect: []uint32{insnNop}, words: []uint32{cbz64(0x1C9D3CD0C, 1, 0x1C9D74820)}},
	// CA::OGL::Context::push_surface asserts on a surface missing from the context's lists
	// (line 1309 in this build); the software context's IOSurface wrapper never adds its
	// surface (the Metal one does), which ends backboardd at the app-to-home zoom. Its
	// not-found branch (after the list scan, cbnz to the found path at 0x1842B3878) adds it
	// instead: mov x0, x21; mov x1, x20; bl Context::track_surface (the add this build
	// calls 0x18435899C, the old cache's add_surface); b found. Harmless where Metal runs:
	// only a surface that used to assert goes this way. (Old cache: 0x18434F8C4.)
	{addr: 0x1842B3840, sum: "e90f5b09e4658c56cd2d152f05529d07ea4dc249ba5332b5b3cb49b3439a2446",
		words: []uint32{0xAA1503E0, 0xAA1403E1, 0x94029455, 0x1400000B}},
	// CoreImage: -[CIContext initWithOptions:] without a Metal device falls back to the GL
	// context (nil on iOS 27): make it the CPU one (CI::SWContext) instead. Here the GL
	// call is objc_msgSend's stub for internalGLContextWithOptions: at 0x1A51881C0; its
	// sibling stub for internalSWContextWithOptions: (0x1A804EFE0) takes the same args
	// (x0 class, x2 options). (Old cache: 0x1A59AD2A8 -> objc_msgSend$internalSW...)
	{addr: 0x1A51881C0, expect: []uint32{0x94BB1B7C}, words: []uint32{0x94BB1B88}},
	// Drop the nil exit for "GLES 3 but no Metal" ("No supported back-end renderer is
	// usable.", cold.2): the tbz after the isMetalAvailable probe becomes a nop, so the
	// GL call above is reached and replaced by the CPU context. (Old cache: 0x1A59AD100.)
	{addr: 0x1A5188018, sum: "e6e0c83a03401f664e9075aeed341daf28fddc1292b8a5d2bb47827196dc7c65", words: []uint32{0xD503201F}},
	// CMCapture: cameracaptured's shader preload block invokes PrewarmThreadSafeSBPs to
	// dlopen Apple-ISP VideoProcessor bundles (VIS, NRF, SDOF, Disparity, SmartStyle,
	// CMImaging) and compile thousands of unused compute pipelines through gpu-host
	// during boot. Skip the call (nop) while keeping the rest of the block so
	// sDeferredShaderCacheCopySemaphore and gShaderPreloadingCompleted still finish
	// cleanly; shaders Camera2 actually uses compile lazily when Camera opens.
	// (Old cache: 0x1B0929CE8; block invoke: FigCapturePreloadShadersInternal_block_invoke_2.)
	{addr: 0x1B074E658, expect: []uint32{0x940000D8}, words: []uint32{0xD503201F}},
	// SpringBoardHome: App Library normally uses Spotlight, whose indexers are disabled in
	// launchd.go. In -[SBHIconLibraryTableViewController _setupLibrary] load the
	// SBHIconLibraryPredicateQueryEngine class (slot 0x1E1839DB0, next to the Spotlight
	// engine's at 0x1E1839DD0 on the same page) to search the icon model locally: only
	// the ldr's offset changes (0xdd0 -> 0xdb0), the adrp already names the page.
	// (Old cache: 0x1C5B15168, two words to another page's slot 0x1E181BD08.)
	{addr: 0x1C4B77770, expect: []uint32{0xF946E900}, words: []uint32{0xF946D900}},
	// PhotosUI: +[PUIImageOnDiskFormat defaultFormat]: use the framework's PNG format.
	// The software compositor cannot display ASTC snapshots. This build's defaultFormat
	// tail-calls defaultATX (b objc_msgSend$defaultATX); make it tail-call +png
	// instead (0x1B3611510), as the old cache's did to its +png. (Old cache: 0x1B409055C.)
	{addr: 0x1B35BB178, expect: []uint32{0x152A9166}, words: []uint32{0x140158E6}},
	// NeutrinoCore: -[NUDevice_iOS _newRendererWithOptions:error:] branches on
	// -shouldRenderUsingMetal; without a Metal device it falls into an assert
	// ("Software renderer is unsupported" at 0x1BEEB1EFD: SBRendererService black
	// wallpaper, widget renderers). Its failing branch (entered by cbz w0 at
	// 0x1BECD0D14) returns [[NUSoftwareRenderer alloc] initWithOptions:options]
	// instead: load the class from its superref slot 0x1E1695A78, alloc through
	// the selector stub for alloc (0x1C00853D0), call initWithOptions:
	// (0x1C003A320) with the retained options in x19, then join the Metal path's
	// tail at 0x1BECD0D24 (mov x20, x0; release x19; mov x0, x20; epilogue).
	// (Old cache: 0x1BFA6F470.)
	{addr: 0x1BECD0D48, sum: "3fbda17051a109ac266985b452d9750a04002312294716335a58b04cc7e70637",
		words: []uint32{0xB0114E28, 0xF9453D00, 0x944ED1A0, 0xAA1303E2, 0x944DA572, 0x17FFFFF2}},
	// BackBoardServices _FBSSnapshot: builds snapshot options with kCASnapshotFormatWideGamut
	// = (x24 == 1) (cmp x24, #1; cset w2, eq; numberWithBool:). With the 8-bit framebuffer
	// the wide-gamut request yields a two-plane 'b3a8' surface the software compositor leaves
	// transparent (PosterBoard keeps that as the wallpaper preview). Request standard gamut
	// instead: the cset becomes mov w2, #0. (Old cache: 0x1A88B49DC, same cset instruction
	// word and sum.)
	{addr: 0x1A7B65770, expect: []uint32{0x1A9F17E2}, sum: "1e30ca8f9b771c2ac76d416391fe1abe6face628dbea9e76339411707d7e1252",
		words: []uint32{0x52800002}},
	// QuartzCore: no display claims extended colours (bit 4 of the CADisplay flags word,
	// built from the 8-bit framebuffer's display flags), so UIKit traits take sRGB while
	// the firmware's asset catalogues are thinned for P3 and apps asking for sRGB get nil
	// (Journal ends on that as it opens). -[CADisplay supportsExtendedColors] (which reads
	// that bit and is what apps query) always reports YES. (Old cache: flags copy forced
	// bit 3 at 0x1843DA054.)
	{addr: 0x1842BE804, expect: []uint32{insnNop}, sum: "88d80f7b2911f06874fd0a826e8b3fad222c3582edd1bcb142fe5f74f6bed796",
		words: []uint32{0x52800020, 0xD65F03C0}},
	// PosterBoard -[PBFHomeScreenPreviewImageBuilder _imageForView:]: draws the view's
	// layer through a Metal texture and CARenderer, whose command queue is nil without a
	// device. Draw it into a UIKit bitmap instead (layer.renderInContext: at its scale);
	// see posterSnapshotProMax. (Old cache: 0x222D56470.)
	{addr: posterPCProMax, expect: []uint32{insnNop}, sum: "547d955c4b7ccb15426f7d0c6d47887353901909751bade9a53fbdf291e84377",
		words: posterSnapshotProMax()},
	// WebCore RenderLayerBacking::screenContentsFormats(): with a P3 display the web
	// process paints RGBA10 ("b3a8") and RGBA16F ("w30r") tiles that the software
	// compositor leaves blank (the page's links still work). Report only RGBA8
	// (ContentsFormat::RGBA8 = 1) for the layer backing: every layer asks for standard
	// contents. (Old cache: 0x1A0687AC4, PlatformCALayer::contentsFormatForLayer's
	// mov w0, #1.)
	{addr: 0x1A0990F5C, sum: "c1fa7bffd35a6d28eac5b2072034c061b4e73948b7e61becb45dbb8ac4413ac6",
		words: []uint32{0x52800020, 0xD65F03C0}},
	// Photos: +[PRSCodableImage dataRepresentationForImage:error:]'s block-invoke
	// builds the image destination with UTTypeHEIC (slot 0x1E0120EE0, same object as
	// _UTTypeHEIC$lazyGOT 0x1E2F2A148) and its slot's value is what
	// initWithTypeRecord:... gets. Use UTTypePNG instead: _UTTypePNG$lazyGOT at
	// 0x1E2F2A170, same page 0x1E2F2A000; only adrp and the ldr offset change
	// (0xEE0 -> 0x170), the following ldr x2,[x8] is shared. PNG is what the
	// software compositor can decode for the photo previews. (Old cache:
	// 0x1C50FF230's block with UTTypePNG directly, 0x1C50FF3F4 in 24B156.)
	{addr: 0x1C50FF3F4, sum: "b15ed6638034ceb5ec27105e47db6669d3afc80e541f63996c8a7cd62b7b5cbc",
		words: []uint32{0xF00EF148, 0xF940B908, 0xF9400102}},
	// Photos: +[PFParallaxAssetResource saveImage:toURL:error:] picks the destination
	// type the same way from the same HEIC slot (0x1E0120EE0): adrp page -> the
	// _UTTypePNG$lazyGOT slot at 0x1E2F2A170 (ldr offset 0xEE0 -> 0x170), then the
	// shared ldr x0,[x8]; identifier and CGImageDestinationCreateWithURL then build a
	// PNG destination. (Old cache: 0x1B36CFF20-ish with UTTypePNG, 0x1B36CF7A8 in 24B156.)
	{addr: 0x1B36CF7A8, sum: "66427e156e7ac369fe6749adcfede6eae3738ce741c7238b4fd48b4e556e17b9",
		words: []uint32{0xF017C2C8, 0xF940B908, 0xF9400100}},
	// AirPlaySupport rtPTPClockServer_registerClientInternal (24B156 x1): the first
	// client makes a CM8021ASClock, which needs the kernel's IOTimeSync gPTP services
	// ikernel has not; real-time audio to AirPlay never starts (-16060). Store
	// CFRetain(CMClockGetHostTimeClock()) in server->clock (x20 + 0x10) instead and
	// carry on at 0x226C4AB8C: the function's error-logging block (only entered by the
	// cbnz at 0x226C4AB88, now unreachable) is replaced by the replacement sequence:
	// CMClockGetHostTimeClock (0x18EB5DB0C) then CFRetain (0x1805F1FE8), both via
	// x16, str x0, [x20, #0x10], b 0x226C4AB8C. (Old cache: 0x229366CC8.)
	{addr: 0x226C4AB74, sum: "eaa611a783c71091852e317cf8fcbe55cb87455957bab7b58c3b628cd8a8e617",
		words: []uint32{0x14000018}},
	{addr: 0x226C4ABD4, sum: "5cbde93fde59b7febb5ef53aa88c56a06016d3a4d795f9324e412b8cbab81632",
		words: []uint32{0xF0B3F890, 0x912C3210, 0xD63F0200, 0xF0ACCD30, 0x913FA210, 0xD63F0200,
			0xF9000A80, 0x17FFFFE7}},
	// Its getRelativeRateAndAnchor (0x226C4A934) converts host times through
	// CM8021ASClockConvertHostTimeToClockTime (0x18EC09AC0), which returns zero for
	// any other clock. Take CMTimeMaximum(h, h) (the same CoreMedia routine it calls
	// at 0x226C4AA5C: 0x18EB612F4, stub 0x22813B730) with x0 = x1 = the time in
	// sp + 0x40 in both calls, so the clock's time is host time at rate 1 as for the
	// old cache's snapshot. The x2 outputs left zero are equal, ending the retry
	// loop. (Old cache: 0x229366B38 / 0x229366B5C -> CMTimeMaximum stub.)
	{addr: 0x226C4A9C4, sum: "91022e14e8c56f352a3a5ba7648def667b8febcce5b0d53e3f737029dabafc4e",
		words: []uint32{0x910103E0}},
	{addr: 0x226C4A9E4, sum: "149873ade3dc28bdbd63324e1077226c8685f287dc1245016c5f9494f16018ae",
		words: []uint32{0x9453C353}},
	{addr: 0x226C4A9E8, sum: "91022e14e8c56f352a3a5ba7648def667b8febcce5b0d53e3f737029dabafc4e",
		words: []uint32{0x910103E0}},
	{addr: 0x226C4AA08, sum: "e309a640a52cf7e2aeb51f0af89caaf091e429e9972b76ee5f5a5fdc7075b9d8",
		words: []uint32{0x9453C34A}},
	// PFFigEncodeCVPixelBufferToData and ...ToURL (PhotosFormats, 24B156 x1): the layer
	// stack's matte and background are encoded as HEIF with the 'hvc1' codec, which fails
	// here (-12782, "Failed to write layer stack contents to file"). Both functions load
	// the same constant CFString-like codec object at 0x1E5B04EB8 (payload 'hvc1') and
	// put it in the destination options; use the 'jpeg' codec object at 0x1E56A43A8 (the
	// one the hasSuffix: checks in this subcache use) instead: adrp x8, 0x1E56A4000;
	// add x8, x8, #0x3a8. (Old cache: 0x1B41B2820 / 0x1B41B2640, add x8,x8,#0x800 ->
	// #0x7a0 on the same dylddata page.)
	{addr: 0x1B36D8AB8, sum: "5abc6547227bdccc1e4e9affcd8e1f9b2576c92f25e2db7b4fd35c9689860afe",
		words: []uint32{0x9018FE68, 0x910EA108}},
	{addr: 0x1B36D8C98, sum: "5abc6547227bdccc1e4e9affcd8e1f9b2576c92f25e2db7b4fd35c9689860afe",
		words: []uint32{0x9018FE68, 0x910EA108}},
	// H264SW (24B156 x1): a non-reference B picture can repeat the preceding reference's
	// frame_num in some streams. With gaps enabled, treating that as a full wrap fills the
	// reference list with missing pictures and turns subsequent frames green (#2139).
	// H.264 8.2.5.2 excludes both PrevRefFrameNum and its modular successor. The cbz w8
	// at 0x2434CB100 (imm 0x90, word 0x34000488) is changed to branch to +0xC
	// (0x2434CB10C, the field path's equality check) before the common successor check
	// (cbz w8, 0x2434CB190), for frames only (cbz w8, word 0x34000068). Genuine gaps still
	// take the usual path. Same instruction word and sum as the old cache's 0x2460E7C48.
	{addr: 0x2434CB100, sum: "9b8402508b5fcaa482a2300aacc7bbe77762bd698de8c86b7de0ea0d67b7511c",
		words: []uint32{0x34000068}},
	// IconServices: -[ISConcreteIcon _prepareImagesForImageDescriptors:] inlines the
	// layered-icon cache exclusion (the old ISShouldSkipCacheForIcon): with no ignoreCache
	// it checks isKindOfClass:ISLayeredIcon and skips -_cachedImageForDescriptor:. The
	// calendar icon's rendered date is part of its cache key and the clock's hands are
	// drawn separately, so allow those two type identifiers to use the cached image as
	// the old cache did, keeping the exclusion for Siri and the other layered icons.
	// At 0x1C11ED934 the tbz w0 (not layered -> use cache) becomes a branch to a
	// trampoline in the zero padding at the end of the image's __TEXT (0x1C1266A00):
	// not layered -> cached path; else [self typeIdentifier]: nil or neither
	// com.apple.application-icon.clock.base nor ...calendar.base -> skip cache
	// (0x1C11ED938), either one -> cached path (0x1C11EDD60). LR and x19 are saved
	// around the two selector stubs (typeIdentifier 0x1C00373E0, isEqualToString:
	// 0x1C00110E0). (Old cache: 0x1C2059ED8 ISShouldSkipCacheForIcon.)
	{addr: 0x1C11ED934, sum: "2321a196c9b5e2d5a1b354d6bcb17b8025ec424fedeeff8114e784e9bd260206",
		words: []uint32{0x1401E433}},
	{addr: 0x1C1266A00, sum: "5b6fb58e61fa475939767d68a446f97f1bff02c0e5935a3ea8bb51e6515783d8",
		words: []uint32{0x34000260, 0xA9BF4FFE, 0xAA1703E0, 0x97B74275, 0xB4000180,
			0xAA0003F3, 0x9012E9A2, 0x91070042, 0xAA1303E0, 0x97B6A9AF, 0x35000100,
			0xAA1303E0, 0xD0139F42, 0x913A6042, 0x97B6A9AA, 0x35000060, 0xA8C14FFE,
			0x17FE1BBD, 0xA8C14FFE, 0x17FE1CC5}},
	// ChronoServices IconStore (24B156 x1): ImageStore/IconStore writes icons with
	// ImageFormat.heic and asks its ImageFormat->UTI identifier helper (0x18BD70EF8,
	// 8 callers in the IconStore file code) for the identifier. HEVC encoding fails with
	// -12782 and leaves chronod with empty temporary files to discard on every boot.
	// Take the PNG case: the helper's two format branches (w21==1 JPEG at 0x18BD71018,
	// w21>=2 HEIC-vs-PNG at 0x18BD71068) both become unconditional and fall through to
	// the "public.png" identifier at 0x18BD710BC for the cache URL extension and the
	// ImageIO destination alike. Same original words and sums as the old cache's
	// 0x18BFF7CAC / 0x18C07A738 (b.ne +0x54 / b.ne +0x3c).
	{addr: 0x18BD71018, sum: "081d2d7226185a2c2cae462a82d5197c19ab6977f7db695a0c81d46897c05a09",
		words: []uint32{0x1400000F}},
	{addr: 0x18BD71068, sum: "149d00acb1a8ab810e3dc36ee798d2d806179a6107fb48c3524cada2f352decd",
		words: []uint32{0x14000015}},
	// WeatherUI: WeatherConditionBackgroundModel.canShowAnimatedBackground takes its
	// disabled path (returns false) so Weather keeps the gradient instead of submitting
	// a VFXLoadRequest. The tbz w0 at 0x2035E8A64 (system capability check before the
	// model's own format check) becomes an unconditional branch to the false path at
	// +0x18, as in the old cache's 0x204EF2CE0 (same original word 0x360000C0 and sum).
	{addr: 0x2035E8A64, sum: "c693e1a59039b59acf290d351674b8d49d6a2a0bd8383f90ef41b2c1e19295e6",
		words: []uint32{0x14000006}},
	// WeatherUI: executeRequests still runs when only removal requests arrive
	// (canShowAnimatedBackground is disabled above). After pendingRequests is
	// drained and replaced with the empty batch, take the empty-queue exit
	// unconditionally instead of entering the VFX batch loop, exactly as the old
	// cache's 0x204EB8A9C did: b.eq -> b, same target 0x2035AAD80.
	{addr: 0x2035AA87C, sum: "9b2c907d70b53de282fd642ac94073567d01468fbf651df1c19a6b173687d3e8",
		words: []uint32{0x14000141}},
}

// The patches of the caches that have their own, by the UUID in the main file's header;
// every other cache gets codePatches, which fail on a cache they were not made for.
var patchesByCache = map[string][]codePatch{
	"5d2c3c24243038ad87c8de1e45cab89c": watchCodePatches,
	"c208f2eb29b03d9eba5645fd90e37b16": macCodePatches,
	proMaxCacheUUID:                    proMaxCodePatches,
}

// Caches whose own patches are CPU-only GPU disables that ikernel restores when a GPU is
// present (via idroid-restore / idroid-restore-apps).
var restoreForGPUByCache = map[string]bool{
	"5d2c3c24243038ad87c8de1e45cab89c": true,
}

// mainCacheFile returns the main cache file in dir: the one whose header
// carries the uuid the patch list is chosen by. Up to arm64e it is named
// dyld_shared_cache_arm64e; the arm64e.x1 caches of iOS 27 (A20) add _x1:
// dyld_shared_cache_arm64e_x1, with numbered subcaches beside it.
func mainCacheFile(dir string) string {
	for _, name := range []string{"dyld_shared_cache_arm64e", "dyld_shared_cache_arm64e_x1"} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// selectCodePatches chooses the patches for the cache in dir, for the calls that follow.
func selectCodePatches(dir string) {
	activePatches = nil // those for the iPhone's cache alone only once it is known to be that
	for _, p := range codePatches {
		if !p.phone {
			activePatches = append(activePatches, p)
		}
	}
	replaced.Lock()
	replaced.uuid, replaced.words = "", map[uint64]uint32{}
	replaced.Unlock()
	main := mainCacheFile(dir)
	if main == "" {
		return
	}
	f, err := os.Open(main)
	if err != nil {
		return
	}
	defer f.Close()
	uuid := make([]byte, 16)
	if _, err := f.ReadAt(uuid, 0x58); err != nil {
		return
	}
	id := fmt.Sprintf("%x", uuid)
	if id == phoneCacheUUID {
		activePatches = codePatches
	} else if id == padCacheUUID {
		for _, p := range codePatches {
			if p.phone && p.alsoPad {
				activePatches = append(activePatches, p)
			}
		}
	}
	if p, ok := patchesByCache[id]; ok {
		activePatches = p
		if restoreForGPUByCache[id] {
			replaced.Lock()
			replaced.uuid = id
			replaced.words = map[uint64]uint32{}
			replaced.Unlock()
		}
	}
}

// What the patches of a cache with a list of its own replaced, by address: the words that
// were in this copy of the firmware, kept on the device beside the cache so that ikernel can
// put them back for a system with a GPU. They are never in this repository: the file is made
// from the user's firmware when it is prepared. A cache patched by an fwprep that kept no
// such file has none (a patch already made tells nothing of what was there), and is not
// restored: its system draws on the CPU as before, until its firmware is installed again.
//
//	uuid 5d2c3c24243038ad87c8de1e45cab89c     the cache's, from its header
//	183aca964 xxxxxxxx                        address and word, hexadecimal, one a line
const restoreFile = "idroid-restore"

var replaced struct {
	sync.Mutex
	uuid  string // "" where the cache has no list of its own: nothing is kept
	words map[uint64]uint32
}

// saveReplaced adds what this run's patches replaced to dir's restoreFile. A word the file
// already has for the cache stays: it is the firmware's.
func saveReplaced(dir string) error {
	replaced.Lock()
	defer replaced.Unlock()
	if replaced.uuid == "" || len(replaced.words) == 0 {
		return nil
	}
	path := filepath.Join(dir, restoreFile)
	words := map[uint64]uint32{}
	for a, w := range replaced.words {
		words[a] = w
	}
	if b, err := os.ReadFile(path); err == nil {
		lines := strings.Split(string(b), "\n")
		if len(lines) > 0 && lines[0] == "uuid "+replaced.uuid {
			for _, l := range lines[1:] {
				var a uint64
				var w uint32
				if n, _ := fmt.Sscanf(l, "%x %x", &a, &w); n == 2 {
					words[a] = w
				}
			}
		}
	}
	addrs := make([]uint64, 0, len(words))
	for a := range words {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i] < addrs[j] })
	var out strings.Builder
	fmt.Fprintf(&out, "uuid %s\n", replaced.uuid)
	for _, a := range addrs {
		fmt.Fprintf(&out, "%x %08x\n", a, words[a])
	}
	return writeFileAtomic(path, []byte(out.String()))
}

// A GPU that draws for the apps but not for the window server (ikernel's `--gpu-not
// backboardd`: a host that took the device under metal2vulkan's small floor, whose
// translator refuses the two-plane blends the watch's window server composites with) gets
// back only the words that are not the window server's: those of restoreFile but the first
// windowServerPatches patches' of the cache's list, in a file of the same form beside it.
const appsRestoreFile = "idroid-restore-apps"

const windowServerPatches = 2

// saveAppsRestore writes dir's appsRestoreFile from its restoreFile, where there is one for
// a cache with a list of its own.
func saveAppsRestore(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, restoreFile))
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if !strings.HasPrefix(lines[0], "uuid ") {
		return nil
	}
	id := strings.TrimPrefix(lines[0], "uuid ")
	patches, ok := patchesByCache[id]
	if !ok || !restoreForGPUByCache[id] || len(patches) < windowServerPatches {
		return nil
	}
	server := map[uint64]bool{}
	for _, p := range patches[:windowServerPatches] {
		for i := range p.words {
			server[p.addr+uint64(i)*4] = true
		}
	}
	out := lines[0] + "\n"
	for _, l := range lines[1:] {
		var a uint64
		var w uint32
		if n, _ := fmt.Sscanf(l, "%x %x", &a, &w); n == 2 && !server[a] {
			out += l + "\n"
		}
	}
	path := filepath.Join(dir, appsRestoreFile)
	if old, err := os.ReadFile(path); err == nil && string(old) == out {
		return nil
	}
	return writeFileAtomic(path, []byte(out))
}

// saveRestoreFiles writes both files for the cache in dir, after its patches were made: a
// fresh preparation and a later run of the patches alone leave the same two.
func saveRestoreFiles(dir string) error {
	if err := saveCPUOverlay(dir); err != nil {
		return err
	}
	if err := saveReplaced(dir); err != nil {
		return err
	}
	return saveAppsRestore(dir)
}

// The phone and pad have different UIKit addresses. Only include explicitly
// verified targets on the pad. The overlays modify private mappings only:
// snapshots depend on the window server, app rendering on whether the process
// itself has Metal. Those can differ on the same boot.
const phoneCacheUUID = "2031cc2ca338374fac86d04d7e4b2b5c"
const padCacheUUID = "a9b5c49dec3a39079f126fb734da05a1"
const cpuFile = "idroid-cpu"
const cpuAppsFile = "idroid-cpu-apps"

// For what a system needs with a GPU as well: the patches ikernel makes in each process's own
// copy of the cache on iOS, whatever draws the window server (kernel/loader.cpp).
const alwaysFile = "idroid-always"

// Also runs on an existing install from fwprep job. Only read the
// subcaches the overlay uses, and never rebase or modify them.
func saveCPUOverlay(dir string) error {
	main := mainCacheFile(dir)
	if main == "" {
		return nil
	}
	f, err := os.Open(main)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var uuid [16]byte
	_, err = f.ReadAt(uuid[:], 0x58)
	f.Close()
	id := hex.EncodeToString(uuid[:])
	if err != nil || (id != phoneCacheUUID && id != padCacheUUID) {
		return nil
	}
	if id == phoneCacheUUID {
		return errors.Join(saveCPUFile(main, dir, id, cpuFile), saveCPUFile(main, dir, id, cpuAppsFile),
			saveCPUFile(main, dir, id, alwaysFile))
	}
	return errors.Join(saveCPUFile(main, dir, id, cpuFile), saveCPUFile(main, dir, id, alwaysFile))
}

// The file a patch with cpuSubcache goes to.
func overlayFile(p codePatch) string {
	switch {
	case p.always:
		return alwaysFile
	case p.cpuApp:
		return cpuAppsFile
	}
	return cpuFile
}

func saveCPUFile(main, dir, id, name string) error {
	path := filepath.Join(dir, name)
	var out strings.Builder
	fmt.Fprintf(&out, "uuid %s\n", id)
	for _, p := range codePatches {
		if p.cpuSubcache == "" || (id == padCacheUUID && !p.padCPU) || overlayFile(p) != name {
			continue
		}
		if err := checkCPUCode(main+p.cpuSubcache, p); err != nil {
			// An app boot can continue after a failed job. Discard a stale overlay.
			if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
				return e
			}
			return err
		}
		for i, w := range p.words {
			fmt.Fprintf(&out, "%x %08x\n", p.addr+4*uint64(i), w)
		}
	}
	out.WriteString("end\n")
	if old, err := os.ReadFile(path); err == nil && string(old) == out.String() {
		return nil
	}
	return writeFileAtomic(path, []byte(out.String()))
}

func checkCPUCode(path string, p codePatch) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	b, err := syscall.Mmap(int(f.Fd()), 0, int(info.Size()), syscall.PROT_READ, syscall.MAP_PRIVATE)
	if err != nil {
		return err
	}
	defer syscall.Munmap(b)
	maps, err := plainMappings(b)
	if err != nil {
		return err
	}
	size := uint64(len(p.words) * 4)
	for _, m := range maps {
		if m.initp&4 != 0 && p.addr >= m.addr && size <= m.size && p.addr-m.addr <= m.size-size {
			off := m.foff + (p.addr - m.addr)
			sum := sha256.Sum256(b[off : off+size])
			if hex.EncodeToString(sum[:]) == p.sum {
				return nil
			}
		}
	}
	return fmt.Errorf("%s: unexpected CPU patch target at %#x", filepath.Base(path), p.addr)
}

var activePatches = codePatches

// applyCodePatches makes the code patches in b. The patches that are not made already
// are all checked before any is made: one that does not fit (a cache they were not made
// for) leaves the cache as it was, and the words of the ones before it as the firmware's
// for restoreFile - made half way, they would look made already on the next run, and
// their words could never be kept for ikernel to put back.
func applyCodePatches(b []byte) (int, error) {
	maps, err := plainMappings(b)
	if err != nil {
		return 0, err
	}
	type located struct {
		p   *codePatch
		off uint64
	}
	var todo []located
	done := 0
	for i := range activePatches {
		p := &activePatches[i]
		if p.cpuSubcache != "" {
			continue
		}
		for _, m := range maps {
			if p.addr < m.addr || p.addr >= m.addr+m.size {
				continue
			}
			off := m.foff + p.addr - m.addr
			if uint64(len(b))-off < uint64(max(len(p.words), len(p.expect)))*4 {
				return 0, fmt.Errorf("patch at %#x is out of range", p.addr)
			}
			same := true
			for i, w := range p.words {
				same = same && le.Uint32(b[off+uint64(i)*4:]) == w
			}
			if !same {
				for i, w := range p.expect {
					if have := le.Uint32(b[off+uint64(i)*4:]); have != w {
						return 0, fmt.Errorf("patch at %#x: found %#x, not %#x", p.addr, have, w)
					}
				}
				if have := sha256.Sum256(b[off : off+uint64(len(p.words))*4]); p.sum != "" && hex.EncodeToString(have[:]) != p.sum {
					return 0, fmt.Errorf("patch at %#x: not the code it was made for", p.addr)
				}
				todo = append(todo, located{p, off})
			}
			done++
			break
		}
	}
	replaced.Lock()
	for _, l := range todo {
		for i, w := range l.p.words {
			if replaced.uuid != "" {
				replaced.words[l.p.addr+uint64(i)*4] = le.Uint32(b[l.off+uint64(i)*4:])
			}
			le.PutUint32(b[l.off+uint64(i)*4:], w)
		}
	}
	replaced.Unlock()
	return done, nil
}

// Options are the host-dependent parts of the preparation.
type Options struct {
	Ldar    bool // LDAPR to LDAR: for a host without RCpc
	NoPauth bool // XPACI to NOP, the stubs' BRAA to BR: for a host without PAuth
	NoLse2  bool // objc_msgSend checks for an entry read in halves: for a host without LSE2
	// PACGA to a UDF that ikernel answers: for a host whose cores do not agree on it
	SoftPacga bool
}

// HostOptions are the options for the machine fwprep runs on (the phone, when the app
// installs the firmware). Elsewhere (a Mac preparing a cache for a device) they are the
// defaults, which suit a host with every feature.
func HostOptions() Options {
	o := hostOptions(runtime.GOOS, runtime.GOARCH, hostHWCap)
	o.SoftPacga = coresDiffer(pacgaByCore())
	return o
}

func hostOptions(goos, goarch string, hwcap func(uint64) bool) Options {
	linux := goos == "linux" || goos == "android"
	arm64 := goarch == "arm64"
	return Options{
		Ldar:    linux && arm64 && !hwcap(hwcapLRCPC),
		NoPauth: linux && arm64 && !hwcap(hwcapPACA),
		NoLse2:  linux && arm64 && !hwcap(hwcapUSCAT),
	}
}

const (
	atHWCap    = 16
	hwcapLRCPC = 1 << 15
	hwcapUSCAT = 1 << 25 // LSE2
	hwcapPACA  = 1 << 30
)

// hostHWCap reports whether AT_HWCAP has bit; true where the auxiliary vector cannot be read.
func hostHWCap(bit uint64) bool {
	aux, err := os.ReadFile("/proc/self/auxv")
	if err != nil {
		return true
	}
	for i := 0; i+16 <= len(aux); i += 16 {
		if le.Uint64(aux[i:]) == atHWCap {
			return le.Uint64(aux[i+8:])&bit != 0
		}
	}
	return true
}

// An install can leave these out before unpacking. The standalone cache command
// also accepts a directory that already contains them.
func discardCacheFile(name string) bool {
	if !strings.HasPrefix(name, "dyld_shared_cache_arm64e") {
		return false
	}
	switch filepath.Ext(name) {
	case ".atlas", ".symbols", ".map":
		return true
	}
	return false
}

// prepareCache prepares the cache files in dir in place and deletes what the device has no
// use for (the symbols, the atlas).
func prepareCache(dir string, o Options, progress func(done, total int)) error {
	selectCodePatches(dir)
	all, err := filepath.Glob(filepath.Join(dir, "dyld_shared_cache_arm64e*"))
	if err != nil {
		return err
	}
	sort.Strings(all)
	var files []string
	for _, p := range all {
		if discardCacheFile(filepath.Base(p)) {
			if err := os.Remove(p); err != nil {
				return err
			}
		} else {
			files = append(files, p)
		}
	}
	// The files are independent of each other: `workers` at once.
	var done atomic.Int64
	var failure error
	var mu sync.Mutex
	next := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range next {
				err := prepareCacheFile(p, o, true)
				mu.Lock()
				if err != nil && failure == nil {
					failure = fmt.Errorf("%s: %w", filepath.Base(p), err)
				}
				n := int(done.Add(1))
				if progress != nil {
					progress(n, len(files))
				}
				mu.Unlock()
			}
		}()
	}
	for _, p := range files {
		next <- p
	}
	close(next)
	wg.Wait()
	if failure != nil {
		return failure
	}
	return saveRestoreFiles(dir)
}

// The standalone cache command knows the UUID before any worker starts. During
// install a subcache may be unpacked before the main file, so leave the small
// UUID-dependent patch list for patchCache once all files are present.
func prepareCacheFile(path string, o Options, patch bool) error {
	return mapFile(path, func(b []byte) error {
		if !strings.HasPrefix(string(b[:7]), "dyld_v1") {
			return nil
		}
		slide, err := slideMappings(b)
		if err != nil {
			return err
		}
		for _, m := range slide {
			if m.sfsize == 0 {
				continue
			}
			if _, err := applySlideV5(b, m); err != nil {
				return err
			}
		}
		plain, err := plainMappings(b)
		if err != nil {
			return err
		}
		for _, m := range plain {
			if m.initp&4 != 0 {
				rewriteTpidrro(b, m)
				rewriteCode(b, m, o)
			}
		}
		if patch {
			_, err = applyCodePatches(b)
		}
		return err
	})
}

// mapFile gives fn the file, mapped shared and writable: what fn changes is the file's.
// Sealed read-only cache files (e.g. macOS after sealMacSystemFiles) are made temporarily
// owner-writable and restored to their original mode once unmapped.
func mapFile(path string, fn func(b []byte) error) error {
	var restoreMode os.FileMode
	restore := false
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil && os.IsPermission(err) {
		if st, serr := os.Stat(path); serr == nil && st.Mode().Perm()&0o200 == 0 {
			if os.Chmod(path, st.Mode().Perm()|0o200) == nil {
				restoreMode = st.Mode().Perm()
				restore = true
				f, err = os.OpenFile(path, os.O_RDWR, 0)
			}
		}
	}
	if restore {
		defer os.Chmod(path, restoreMode)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() < 0x200 {
		return err
	}
	b, err := syscall.Mmap(int(f.Fd()), 0, int(info.Size()), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return err
	}
	defer syscall.Munmap(b)
	return fn(b)
}

// patchCache makes the code patches alone, in a prepared cache: for a patch added since.
func patchCache(dir string) error {
	selectCodePatches(dir)
	all, err := filepath.Glob(filepath.Join(dir, "dyld_shared_cache_arm64e*"))
	if err != nil {
		return err
	}
	for _, p := range all {
		if !cacheFileName.MatchString(filepath.Base(p)) {
			continue
		}
		if err := mapFile(p, func(b []byte) error {
			if !strings.HasPrefix(string(b[:7]), "dyld_v1") {
				return nil
			}
			_, err := applyCodePatches(b)
			return err
		}); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(p), err)
		}
	}
	return saveRestoreFiles(dir)
}

// A root prepared by an older fwprep gets the code patches added since, before a boot
// (`fwprep job`): the cache's files are patched in place, as `cache -patch-only` does, once for
// each version of the list (a patch already made is left). The Data volume is not touched.
const (
	watchCachePatchVersion = "2\n"        // 1: the empty face gallery; 2: appsRestoreFile
	phoneCachePatchVersion = "phone-10\n" // 1: display gamut; 2: display query retry budget (also iPad); 3: ChronoServices PNG icons; 4: snapshots' gamut; 5: also iPad; 6: SpringBoard snapshot; 7: App Library search; 8: Clock and Calendar bases; 9: skip cameracaptured ISP shader prewarm; 10: AirPlay real-time PTP clock on host time
)

func refreshCachePatches(root string) error {
	if isMac(root) {
		return nil // refreshMacCachePatches
	}
	version := phoneCachePatchVersion
	if isWatch(root) {
		version = watchCachePatchVersion
	}
	dir := ""
	for _, rel := range []string{"private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld",
		"System/Library/Caches/com.apple.dyld"} {
		d := filepath.Join(root, rel)
		if mainCacheFile(d) != "" {
			dir = d
			break
		}
	}
	if dir == "" {
		return nil // no cache yet: an install prepares it with this list
	}
	stamp := filepath.Join(root, "System/Library/Caches/idroid/cache-patches.version")
	if b, err := os.ReadFile(stamp); err == nil && string(b) == version {
		return nil
	}
	if err := patchCache(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(stamp), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(stamp, []byte(version))
}

// The images that have PACGA (iOS 27.2.1's: 732 of them).
var pacgaImages = []string{
	"/usr/lib/libobjc.A.dylib",
	"/usr/lib/system/libsystem_trace.dylib",
	"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
	"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics",
	"/System/Library/Frameworks/Foundation.framework/Foundation",
	"/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",
}

// An iPhone's, iPad's or watch's cache whose PACGA were left, for want of the knowledge that this
// host's cores do not agree on it, has them rewritten before a boot (`fwprep job`): by an older
// fwprep, by one on a computer, or when Android let it run on some of the cores only. Preparing
// the firmware anew would mean downloading it again. Only the images above are looked at, which
// the main file's image table places. The stamp says it is done; where the cores agree, or cannot
// be asked, there is none, and the next boot asks them again.
const softPacgaVersion = "1\n"

func refreshSoftPacga(root string, cores func() []coreCode) error {
	if isMac(root) {
		return nil
	}
	dir := ""
	for _, rel := range []string{"private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld",
		"System/Library/Caches/com.apple.dyld"} {
		d := filepath.Join(root, rel)
		if mainCacheFile(d) != "" {
			dir = d
			break
		}
	}
	if dir == "" {
		return nil // no cache yet: an install prepares it so
	}
	stamp := filepath.Join(root, "System/Library/Caches/idroid/soft-pacga.version")
	if b, err := os.ReadFile(stamp); err == nil && string(b) == softPacgaVersion {
		return nil
	}
	codes := cores()
	if !coresDiffer(codes) {
		return nil
	}
	fmt.Printf("this processor's cores do not agree on PACGA (%s): ikernel computes it for the shared cache\n",
		describeCores(codes))
	at, err := imageAddresses(mainCacheFile(dir), pacgaImages)
	if err != nil {
		return err
	}
	all, err := filepath.Glob(filepath.Join(dir, "dyld_shared_cache_arm64e*"))
	if err != nil {
		return err
	}
	for _, p := range all {
		if !cacheFileName.MatchString(filepath.Base(p)) {
			continue
		}
		if err := mapFile(p, func(b []byte) error {
			if !strings.HasPrefix(string(b[:7]), "dyld_v1") {
				return nil
			}
			plain, err := plainMappings(b)
			if err != nil {
				return err
			}
			for _, m := range plain {
				for _, a := range at {
					if m.initp&4 != 0 && a >= m.addr && a+32 <= m.addr+m.size {
						rewriteImage(b, m, m.foff+a-m.addr, Options{SoftPacga: true})
					}
				}
			}
			return nil
		}); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(p), err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(stamp), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(stamp, []byte(softPacgaVersion))
}

// imageAddresses looks the named images up in the image table of a cache's main file
// (dyld_cache_header's imagesOffset and imagesCount, or the older fields where those are 0):
// 32 bytes each, the header's address first and the path's file offset at 24.
func imageAddresses(main string, names []string) ([]uint64, error) {
	var at []uint64
	err := mapFile(main, func(b []byte) error {
		size := uint64(len(b))
		off, count := uint64(le.Uint32(b[0x1C0:])), uint64(le.Uint32(b[0x1C4:]))
		if count == 0 {
			off, count = uint64(le.Uint32(b[0x18:])), uint64(le.Uint32(b[0x1C:]))
		}
		if off+count*32 > size {
			return fmt.Errorf("image table outside the file")
		}
		for i := uint64(0); i < count; i++ {
			e := b[off+i*32:]
			path := uint64(le.Uint32(e[24:]))
			if path >= size {
				continue
			}
			name, _, _ := bytes.Cut(b[path:min(path+1024, size)], []byte{0})
			if slices.Contains(names, string(name)) {
				at = append(at, le.Uint64(e))
			}
		}
		return nil
	})
	return at, err
}

const macCachePatchVersion = "mac-4\n" // mac-1: libmalloc fallback; mac-2: .resolve/33, umask perms, 8-bit FB, LaunchAgents prune; mac-3: HW cursor (CAUseSWCursor=false); mac-4: admin group darwin

func refreshMacCachePatches(root string) error {
	if !isMac(root) {
		return nil
	}
	var dir string
	for _, rel := range []string{
		"System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
		"System/Library/dyld",
	} {
		cand := filepath.Join(root, rel)
		if mainCacheFile(cand) != "" {
			dir = cand
			break
		}
	}
	if dir == "" {
		return nil
	}
	stamp := filepath.Join(root, "System/Library/Caches/idroid/cache-patches.version")
	if b, err := os.ReadFile(stamp); err == nil && string(b) == macCachePatchVersion {
		return nil
	}
	if err := patchCache(dir); err != nil {
		return err
	}
	if err := repairMacOSData(root); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(stamp), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(stamp, []byte(macCachePatchVersion))
}

// cloneCache puts the firmware's cache files from src into dir, as clones where the file
// system has them (APFS: only the blocks the preparation changes take space), for
// prepareCache to prepare: the main file and its subcaches, not the symbols, the atlas or
// what other tools leave beside them (ipsw's .a2s). The arm64e.x1 caches add
// _x1 to the name (dyld_shared_cache_arm64e_x1, .01 ... .79).
var cacheFileName = regexp.MustCompile(`^dyld_shared_cache_arm64e(_x1)?(\.[0-9]+(\.dyld[a-z]+)?)?$`)

func cloneCache(src, dir string) error {
	all, err := filepath.Glob(filepath.Join(src, "dyld_shared_cache_arm64e*"))
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return fmt.Errorf("no dyld_shared_cache_arm64e* in %s", src)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, p := range all {
		if !cacheFileName.MatchString(filepath.Base(p)) {
			continue
		}
		to := filepath.Join(dir, filepath.Base(p))
		os.Remove(to)
		if runtime.GOOS == "darwin" && exec.Command("cp", "-c", p, to).Run() == nil {
			continue
		}
		if err := copyFile(p, to); err != nil {
			return err
		}
	}
	return nil
}

func cacheCmd(args []string) error {
	fl := flag.NewFlagSet("cache", flag.ExitOnError)
	from := fl.String("from", "", "the firmware's cache directory, copied into DIR first (DIR is otherwise prepared in place)")
	patchOnly := fl.Bool("patch-only", false, "only the code patches, in a prepared DIR")
	o := HostOptions()
	fl.BoolVar(&o.Ldar, "ldar", o.Ldar, "rewrite LDAPR to LDAR, for a device without RCpc (the default on such a device)")
	fl.BoolVar(&o.SoftPacga, "softpacga", o.SoftPacga, "have ikernel compute PACGA, for a device whose cores do not agree on it (the default on such a device)")
	fl.BoolVar(&o.NoPauth, "nopauth", o.NoPauth, "rewrite XPACI and the stubs' BRAA, for a device without PAuth (the default on such a device)")
	fl.BoolVar(&o.NoLse2, "nolse2", o.NoLse2, "make objc_msgSend check for a method cache's entry read in halves, for a device without LSE2 (the default on such a device)")
	fl.Parse(args)
	if fl.NArg() != 1 || (*from != "" && *patchOnly) {
		usage()
	}
	dir := fl.Arg(0)
	if *patchOnly {
		return patchCache(dir)
	}
	if *from != "" {
		if err := cloneCache(*from, dir); err != nil {
			return err
		}
	}
	return prepareCache(dir, o, func(done, total int) { fmt.Printf("progress %d %d\n", done, total) })
}
