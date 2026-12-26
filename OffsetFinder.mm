// OffsetFinder.mm
// Runtime Mach-O AOB & Heap Offset Finder for Flutter iOS (App.framework/App)
// Build: xcrun -sdk iphoneos clang++ -arch arm64 -shared -fobjc-arc -framework UIKit -framework Foundation -o OffsetFinder.dylib OffsetFinder.mm

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <mach/vm_map.h>
#include <stdint.h>
#include <string.h>
#include <vector>

namespace {

struct AppMachOInfo {
    bool found = false;
    const struct mach_header_64 *header = nullptr;
    intptr_t slide = 0;
    uintptr_t textStart = 0;
    size_t textSize = 0;
    uintptr_t dataEndRva = 0;
};

struct AOBPattern {
    const char *name;
    const char *pattern; // space-separated hex bytes, "??" for wildcard
    int32_t patchOffset; // offset from match start to target instruction
};

// Masked AOB signatures extracted from kiemhiep (App.framework/App v1.38.0)
static const AOBPattern kPatterns[] = {
    {
        "Damage_Multiplier",
        "f1 2a 80 d2 03 68 71 fc 60 20 61 1e ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 60 1c a3 4e a0 83 1a fc",
        16
    },
    {
        "Drop_Site_1",
        "44 00 80 d2 0d 00 00 14 a1 83 5f f8 ?? ?? ?? ?? ?? ?? ?? ?? 71 9f 40 91 20 5a 47 fd 00 20 61 1e 6d 00 00 54",
        16
    },
    {
        "Drop_Site_2",
        "04 12 91 9a a1 83 5f f8 a4 83 1b f8 ?? ?? ?? ?? ?? ?? ?? ?? 20 05 20 37 61 1b 7d fd 20 20 60 1e ad 01 00 54",
        16
    },
    {
        "Drop_Site_3",
        "26 ff ff 17 e2 03 09 aa a1 83 5f f8 ?? ?? ?? ?? ?? ?? ?? ?? 60 1f 7d fd 00 20 61 1e 0d 0a 00 54 a2 83 5d f8",
        16
    },
    {
        "Drop_Site_4",
        "e0 03 03 aa 09 00 00 14 a1 83 5f f8 ?? ?? ?? ?? ?? ?? ?? ?? 71 27 40 91 20 32 44 fd 00 20 61 1e ed 0a 00 54",
        16
    },
    {
        "Drop_Site_5",
        "41 68 71 f8 01 03 20 36 a1 83 5f f8 ?? ?? ?? ?? ?? ?? ?? ?? 64 27 40 91 84 d8 42 f9 ?? ?? ?? ?? e1 03 00 aa",
        16
    },
    {
        "EXP_Multiplier",
        "61 72 40 f8 23 00 62 9e 64 08 61 1e 81 28 62 1e ?? ?? ?? ?? a2 03 1b fc 14 f0 42 f8 9f 8e 01 f1 ab 13 00 54",
        16
    },
    {
        "GodMode_InDmg",
        "e0 03 01 aa a1 03 1e f8 e1 03 02 aa a2 83 1d f8 ?? ?? ?? ?? 82 f0 41 f8 83 70 43 f8 70 a3 40 91 10 d2 41 f9",
        16
    },
    {
        "FreeIAP_Check_1",
        "a0 03 57 f8 a1 83 16 f8 20 70 00 f8 b0 03 58 f8 ?? ?? ?? ?? de 97 41 f9 fe 41 00 a9 ?? ?? ?? ?? 80 01 20 37",
        16
    },
    {
        "FreeIAP_Check_2",
        "e1 03 05 aa e2 03 04 aa a5 03 1d f8 ?? ?? ?? ?? ?? ?? ?? ?? e0 03 16 aa ?? ?? ?? ?? 40 3b 40 f9 00 f0 50 f9",
        16
    }
};

AppMachOInfo InspectAppFramework() {
    AppMachOInfo info;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || !strstr(name, "App.framework/App")) continue;

        const struct mach_header_64 *hdr =
            reinterpret_cast<const struct mach_header_64 *>(_dyld_get_image_header(i));
        if (!hdr || hdr->magic != MH_MAGIC_64) break;

        info.found = true;
        info.header = hdr;
        info.slide = _dyld_get_image_vmaddr_slide(i);

        const uint8_t *cmdPtr = reinterpret_cast<const uint8_t *>(hdr + 1);
        for (uint32_t c = 0; c < hdr->ncmds; c++) {
            const struct load_command *lc = reinterpret_cast<const struct load_command *>(cmdPtr);
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *seg =
                    reinterpret_cast<const struct segment_command_64 *>(cmdPtr);
                if (strcmp(seg->segname, "__TEXT") == 0) {
                    const struct section_64 *sec =
                        reinterpret_cast<const struct section_64 *>(seg + 1);
                    for (uint32_t s = 0; s < seg->nsects; s++) {
                        if (strcmp(sec[s].sectname, "__text") == 0) {
                            info.textStart = static_cast<uintptr_t>(sec[s].addr) + info.slide;
                            info.textSize = static_cast<size_t>(sec[s].size);
                        }
                    }
                } else if (strcmp(seg->segname, "__DATA") == 0) {
                    info.dataEndRva = static_cast<uintptr_t>(seg->vmaddr + seg->vmsize);
                }
            }
            cmdPtr += lc->cmdsize;
        }
        break;
    }
    return info;
}

bool ParsePattern(const char *str, std::vector<uint8_t> &bytes, std::vector<uint8_t> &mask) {
    bytes.clear();
    mask.clear();
    const char *p = str;
    while (*p) {
        while (*p == ' ') p++;
        if (!*p) break;
        if (p[0] == '?' && p[1] == '?') {
            bytes.push_back(0);
            mask.push_back(0);
            p += 2;
        } else {
            char buf[3] = { p[0], p[1], 0 };
            bytes.push_back(static_cast<uint8_t>(strtoul(buf, nullptr, 16)));
            mask.push_back(1);
            p += (p[1] ? 2 : 1);
        }
    }
    return !bytes.empty();
}

std::vector<uintptr_t> ScanAOB(uintptr_t start, size_t size, const char *patternStr, size_t maxHits = 8) {
    std::vector<uintptr_t> results;
    std::vector<uint8_t> pat, msk;
    if (!ParsePattern(patternStr, pat, msk) || size < pat.size()) return results;

    const uint8_t *mem = reinterpret_cast<const uint8_t *>(start);
    const size_t n = pat.size();
    for (size_t i = 0; i <= size - n; i += 4) { // ARM64 instructions are 4-byte aligned
        bool ok = true;
        for (size_t j = 0; j < n; j++) {
            if (msk[j] && mem[i + j] != pat[j]) {
                ok = false;
                break;
            }
        }
        if (ok) {
            results.push_back(start + i);
            if (results.size() >= maxHits) break;
        }
    }
    return results;
}

// Self-task heap scanner for live Dart values (Double / Smi64 / Smi32 / Int32)
enum HeapScanType : NSInteger {
    HeapTypeDouble = 0,
    HeapTypeSmi64  = 1,
    HeapTypeSmi32  = 2,
    HeapTypeInt32  = 3,
};

std::vector<uintptr_t> gHeapCandidates;

static bool MatchAtAddress(uintptr_t addr, double targetD, int64_t targetI, HeapScanType type) {
    vm_size_t outSize = 0;
    uint8_t raw[8] = {0};
    size_t sz = (type == HeapTypeDouble || type == HeapTypeSmi64) ? 8 : 4;
    if (vm_read_overwrite(mach_task_self(), addr, sz, reinterpret_cast<vm_address_t>(raw), &outSize) != KERN_SUCCESS || outSize != sz) {
        return false;
    }
    if (type == HeapTypeDouble) {
        double v = *reinterpret_cast<double *>(raw);
        return fabs(v - targetD) < 0.001;
    } else if (type == HeapTypeSmi64) {
        int64_t v = *reinterpret_cast<int64_t *>(raw);
        return v == (targetI << 1);
    } else if (type == HeapTypeSmi32) {
        int32_t v = *reinterpret_cast<int32_t *>(raw);
        return v == static_cast<int32_t>(targetI << 1);
    } else {
        int32_t v = *reinterpret_cast<int32_t *>(raw);
        return v == static_cast<int32_t>(targetI);
    }
}

std::vector<uintptr_t> ScanHeap(double targetD, int64_t targetI, HeapScanType type, bool nextScan) {
    std::vector<uintptr_t> hits;
    if (nextScan && !gHeapCandidates.empty()) {
        for (uintptr_t addr : gHeapCandidates) {
            if (MatchAtAddress(addr, targetD, targetI, type)) {
                hits.push_back(addr);
            }
        }
        gHeapCandidates = hits;
        return hits;
    }

    size_t step = (type == HeapTypeDouble || type == HeapTypeSmi64) ? 8 : 4;
    vm_address_t addr = 0;
    vm_size_t size = 0;
    while (true) {
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t objName = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64,
                                        reinterpret_cast<vm_region_info_t>(&info), &count, &objName);
        if (kr != KERN_SUCCESS) break;

        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE) &&
            size > 0 && size <= 64 * 1024 * 1024) {
            const size_t chunk = 65536;
            std::vector<uint8_t> buf(chunk);
            for (vm_size_t off = 0; off < size; off += chunk) {
                vm_size_t toRead = (size - off < chunk) ? (size - off) : chunk;
                vm_size_t outRead = 0;
                if (vm_read_overwrite(mach_task_self(), addr + off, toRead,
                                      reinterpret_cast<vm_address_t>(buf.data()), &outRead) == KERN_SUCCESS) {
                    for (vm_size_t b = 0; b + step <= outRead; b += step) {
                        bool ok = false;
                        if (type == HeapTypeDouble) {
                            double v = *reinterpret_cast<double *>(buf.data() + b);
                            ok = (fabs(v - targetD) < 0.001);
                        } else if (type == HeapTypeSmi64) {
                            int64_t v = *reinterpret_cast<int64_t *>(buf.data() + b);
                            ok = (v == (targetI << 1));
                        } else if (type == HeapTypeSmi32) {
                            int32_t v = *reinterpret_cast<int32_t *>(buf.data() + b);
                            ok = (v == static_cast<int32_t>(targetI << 1));
                        } else {
                            int32_t v = *reinterpret_cast<int32_t *>(buf.data() + b);
                            ok = (v == static_cast<int32_t>(targetI));
                        }
                        if (ok) {
                            hits.push_back(addr + off + b);
                            if (hits.size() >= 200000) {
                                gHeapCandidates = hits;
                                return hits;
                            }
                        }
                    }
                }
            }
        }
        addr += size;
    }
    gHeapCandidates = hits;
    return hits;
}

size_t WriteHeapValue(double targetD, int64_t targetI, HeapScanType type) {
    size_t written = 0;
    for (uintptr_t addr : gHeapCandidates) {
        kern_return_t kr = KERN_FAILURE;
        if (type == HeapTypeDouble) {
            kr = vm_write(mach_task_self(), addr, reinterpret_cast<vm_offset_t>(&targetD), sizeof(double));
        } else if (type == HeapTypeSmi64) {
            int64_t v = (targetI << 1);
            kr = vm_write(mach_task_self(), addr, reinterpret_cast<vm_offset_t>(&v), sizeof(int64_t));
        } else if (type == HeapTypeSmi32) {
            int32_t v = static_cast<int32_t>(targetI << 1);
            kr = vm_write(mach_task_self(), addr, reinterpret_cast<vm_offset_t>(&v), sizeof(int32_t));
        } else {
            int32_t v = static_cast<int32_t>(targetI);
            kr = vm_write(mach_task_self(), addr, reinterpret_cast<vm_offset_t>(&v), sizeof(int32_t));
        }
        if (kr == KERN_SUCCESS) written++;
    }
    return written;
}

} // namespace

@interface AstrixOffsetWindow : UIWindow
@end

@implementation AstrixOffsetWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    if (hit == self || hit == self.rootViewController.view) return nil;
    return hit;
}
@end

@interface AstrixOffsetFinderVC : UIViewController
@property (nonatomic, strong) AstrixOffsetWindow *overlayWindow;
@property (nonatomic, strong) UIView *panel;
@property (nonatomic, strong) UIButton *toggleBtn;
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UITextField *heapInput;
@property (nonatomic, strong) UISegmentedControl *typeSeg;
@property (nonatomic, copy) NSString *lastReport;
@end

@implementation AstrixOffsetFinderVC

+ (instancetype)shared {
    static AstrixOffsetFinderVC *inst = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ inst = [AstrixOffsetFinderVC new]; });
    return inst;
}

- (UIWindowScene *)activeWindowScene {
    UIWindowScene *fallback = nil;
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (![s isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene *ws = (UIWindowScene *)s;
        if (ws.activationState == UISceneActivationStateForegroundActive) return ws;
        if (!fallback) fallback = ws;
    }
    return fallback;
}

- (void)attach {
    if (self.overlayWindow) return;
    UIWindowScene *scene = [self activeWindowScene];
    if (!scene) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [self attach];
        });
        return;
    }
    CGRect bounds = scene.coordinateSpace.bounds;
    self.overlayWindow = [[AstrixOffsetWindow alloc] initWithWindowScene:scene];
    self.overlayWindow.frame = bounds;
    self.overlayWindow.windowLevel = UIWindowLevelAlert + 500;
    self.overlayWindow.backgroundColor = UIColor.clearColor;
    self.overlayWindow.rootViewController = self;
    self.overlayWindow.hidden = NO;

    self.toggleBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    self.toggleBtn.frame = CGRectMake(16, 200, 48, 48);
    self.toggleBtn.layer.cornerRadius = 24;
    self.toggleBtn.backgroundColor = [UIColor colorWithRed:0.08 green:0.12 blue:0.18 alpha:0.9];
    self.toggleBtn.layer.borderWidth = 1.5;
    self.toggleBtn.layer.borderColor = UIColor.cyanColor.CGColor;
    [self.toggleBtn setTitle:@"OF" forState:UIControlStateNormal];
    [self.toggleBtn setTitleColor:UIColor.cyanColor forState:UIControlStateNormal];
    self.toggleBtn.titleLabel.font = [UIFont boldSystemFontOfSize:14];
    [self.toggleBtn addTarget:self action:@selector(togglePanel) forControlEvents:UIControlEventTouchUpInside];
    [self.toggleBtn addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(panView:)]];
    [self.view addSubview:self.toggleBtn];

    self.panel = [[UIView alloc] initWithFrame:CGRectMake(20, 160, 320, 412)];
    self.panel.backgroundColor = [UIColor colorWithRed:0.07 green:0.09 blue:0.13 alpha:0.95];
    self.panel.layer.cornerRadius = 12;
    self.panel.layer.borderWidth = 1;
    self.panel.layer.borderColor = UIColor.cyanColor.CGColor;
    self.panel.hidden = YES;
    [self.panel addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(panView:)]];
    [self.view addSubview:self.panel];

    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(12, 8, 296, 24)];
    title.text = @"Astrix Offset Finder (Runtime)";
    title.textColor = UIColor.cyanColor;
    title.font = [UIFont boldSystemFontOfSize:14];
    [self.panel addSubview:title];

    UIButton *startBtn = [self makeBtn:@"AOB"       frame:CGRectMake(12,  38, 70, 34) color:UIColor.systemGreenColor action:@selector(runAOBScan)];
    UIButton *saveBtn  = [self makeBtn:@"Dump"      frame:CGRectMake(87,  38, 70, 34) color:UIColor.systemTealColor  action:@selector(runDumpSave)];
    UIButton *maxBtn   = [self makeBtn:@"Max Slots" frame:CGRectMake(162, 38, 82, 34) color:UIColor.systemPinkColor  action:@selector(runMaxAllSlots)];
    UIButton *copyBtn  = [self makeBtn:@"Copy"      frame:CGRectMake(249, 38, 59, 34) color:UIColor.systemBlueColor  action:@selector(copyReport)];
    [self.panel addSubview:startBtn];
    [self.panel addSubview:saveBtn];
    [self.panel addSubview:maxBtn];
    [self.panel addSubview:copyBtn];

    self.typeSeg = [[UISegmentedControl alloc] initWithItems:@[@"Double", @"Smi64", @"Smi32", @"Int32"]];
    self.typeSeg.frame = CGRectMake(12, 78, 296, 28);
    self.typeSeg.selectedSegmentIndex = 1; // Default Smi64 (Dart int)
    [self.panel addSubview:self.typeSeg];

    self.heapInput = [[UITextField alloc] initWithFrame:CGRectMake(12, 112, 92, 32)];
    self.heapInput.backgroundColor = [UIColor colorWithWhite:1 alpha:0.1];
    self.heapInput.textColor = UIColor.whiteColor;
    self.heapInput.font = [UIFont systemFontOfSize:12];
    self.heapInput.placeholder = @"value";
    self.heapInput.keyboardType = UIKeyboardTypeDecimalPad;
    self.heapInput.layer.cornerRadius = 6;
    [self.panel addSubview:self.heapInput];

    UIButton *firstBtn = [self makeBtn:@"First" frame:CGRectMake(110, 112, 62, 32) color:UIColor.systemOrangeColor action:@selector(runHeapFirst)];
    UIButton *nextBtn  = [self makeBtn:@"Next"  frame:CGRectMake(178, 112, 62, 32) color:UIColor.systemPurpleColor action:@selector(runHeapNext)];
    UIButton *setBtn   = [self makeBtn:@"Set"   frame:CGRectMake(246, 112, 62, 32) color:UIColor.systemRedColor action:@selector(runHeapSet)];
    [self.panel addSubview:firstBtn];
    [self.panel addSubview:nextBtn];
    [self.panel addSubview:setBtn];

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(12, 152, 296, 248)];
    self.logView.backgroundColor = [UIColor colorWithWhite:0 alpha:0.4];
    self.logView.textColor = UIColor.whiteColor;
    self.logView.font = [UIFont fontWithName:@"Menlo" size:10.5];
    self.logView.editable = NO;
    self.logView.layer.cornerRadius = 6;
    self.logView.text = @"Press 'Start AOB Scan' to inspect App.framework/App.";
    [self.panel addSubview:self.logView];
}

- (UIButton *)makeBtn:(NSString *)title frame:(CGRect)frame color:(UIColor *)color action:(SEL)sel {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.frame = frame;
    b.backgroundColor = [color colorWithAlphaComponent:0.25];
    b.layer.cornerRadius = 6;
    b.layer.borderWidth = 1;
    b.layer.borderColor = color.CGColor;
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont boldSystemFontOfSize:12];
    [b addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (void)togglePanel {
    self.panel.hidden = !self.panel.hidden;
}

- (void)panView:(UIPanGestureRecognizer *)pan {
    CGPoint delta = [pan translationInView:self.view];
    pan.view.center = CGPointMake(pan.view.center.x + delta.x, pan.view.center.y + delta.y);
    [pan setTranslation:CGPointZero inView:self.view];
}

- (void)runAOBScan {
    self.logView.text = @"Scanning App.framework/App __TEXT.__text...\n";
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        AppMachOInfo info = InspectAppFramework();
        NSMutableString *out = [NSMutableString string];
        if (!info.found) {
            [out appendString:@"ERROR: App.framework/App not loaded.\n"];
        } else {
            [out appendFormat:@"App Header : %p\n", info.header];
            [out appendFormat:@"ASLR Slide : 0x%lx\n", (long)info.slide];
            [out appendFormat:@"__text     : 0x%lx (size 0x%zx)\n", (unsigned long)(info.textStart - info.slide), info.textSize];
            [out appendFormat:@"__DATA end : 0x%lx (cave: 0x%lx)\n\n", (unsigned long)info.dataEndRva, (unsigned long)(info.dataEndRva - 0x30)];

            size_t count = sizeof(kPatterns) / sizeof(kPatterns[0]);
            for (size_t i = 0; i < count; i++) {
                auto hits = ScanAOB(info.textStart, info.textSize, kPatterns[i].pattern);
                if (hits.empty()) {
                    [out appendFormat:@"[MISS] %s\n", kPatterns[i].name];
                } else {
                    for (uintptr_t h : hits) {
                        uintptr_t rva = (h - info.slide) + kPatterns[i].patchOffset;
                        [out appendFormat:@"[HIT ] %-18s RVA=0x%lx\n", kPatterns[i].name, (unsigned long)rva];
                    }
                }
            }
        }

        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *path = [docs stringByAppendingPathComponent:@"astrix_offsets.txt"];
        [out writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];

        dispatch_async(dispatch_get_main_queue(), ^{
            self.lastReport = out;
            self.logView.text = [NSString stringWithFormat:@"%@\nSaved: %@", out, path];
        });
    });
}

- (void)runMaxAllSlots {
    NSUserDefaults *ud = NSUserDefaults.standardUserDefaults;
    NSDictionary *defs = [ud dictionaryRepresentation];
    NSMutableArray<NSString *> *slotKeys = [NSMutableArray array];
    for (NSString *k in defs.allKeys) {
        if ([k hasPrefix:@"flutter.hero_slot_"]) [slotKeys addObject:k];
    }
    [slotKeys sortUsingSelector:@selector(compare:)];

    NSMutableString *log = [NSMutableString stringWithFormat:@"Found %lu hero slots:\n", (unsigned long)slotKeys.count];
    int updated = 0;
    for (NSString *k in slotKeys) {
        id raw = defs[k];
        if (![raw isKindOfClass:[NSString class]]) continue;
        NSData *d = [(NSString *)raw dataUsingEncoding:NSUTF8StringEncoding];
        if (!d) continue;
        NSError *err = nil;
        NSMutableDictionary *json = [NSJSONSerialization JSONObjectWithData:d options:NSJSONReadingMutableContainers error:&err];
        if (![json isKindOfClass:[NSMutableDictionary class]] || err) continue;

        if ([json[@"tb"] isKindOfClass:[NSMutableArray class]] && [json[@"tb"] count] > 1) {
            json[@"tb"][1] = @999999999; // Than Thiet
        }
        if ([json[@"eg"] isKindOfClass:[NSMutableArray class]] && [json[@"eg"] count] > 12) {
            json[@"eg"][11] = @999999999; // Tinh Thach
            json[@"eg"][12] = @999999999; // Hung Thu Tinh Phach
        }
        if (json[@"shards"]) json[@"shards"] = @999999999;
        if (json[@"gold"])   json[@"gold"]   = @999999999999LL;
        if ([json[@"th"] isKindOfClass:[NSMutableArray class]] && [json[@"th"] count] > 0) {
            json[@"th"][0] = @999999999;
        }
        if ([json[@"pe"] isKindOfClass:[NSMutableArray class]] && [json[@"pe"] count] > 0) {
            json[@"pe"][0] = @999999999;
        }
        if ([json[@"tk"] isKindOfClass:[NSMutableArray class]] && [json[@"tk"] count] > 0) {
            json[@"tk"][0] = @999999999;
        }
        if ([json[@"arena"] isKindOfClass:[NSMutableArray class]] && [json[@"arena"] count] > 1) {
            json[@"arena"][1] = @999999999;
        }
        if ([json[@"sect"] isKindOfClass:[NSMutableArray class]] && [json[@"sect"] count] > 2) {
            json[@"sect"][1] = @999999999;
            json[@"sect"][2] = @999999999;
        }

        if (json[@"savedAt"]) {
            json[@"savedAt"] = @((long long)([[NSDate date] timeIntervalSince1970] * 1000.0));
        }

        NSData *outData = [NSJSONSerialization dataWithJSONObject:json options:0 error:nil];
        if (outData) {
            NSString *outStr = [[NSString alloc] initWithData:outData encoding:NSUTF8StringEncoding];
            [ud setObject:outStr forKey:k];
            updated++;
            [log appendFormat:@"• %@ (%@): MAXED\n", k, json[@"name"] ?: @"?"];
        }
    }
    [ud synchronize];
    [log appendFormat:@"\nUpdated %d slots.\nExiting in 1s to lock save...", updated];
    self.lastReport = log;
    self.logView.text = log;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        exit(0);
    });
}

- (void)runDumpSave {
    self.logView.text = @"Inspecting hero_slot_* JSON & NSUserDefaults...\n";
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableString *out = [NSMutableString string];
        NSDictionary *defs = [NSUserDefaults.standardUserDefaults dictionaryRepresentation];

        [out appendString:@"=== FULL HERO SLOTS (JSON) ===\n"];
        for (int s = 0; s < 3; s++) {
            NSString *key = [NSString stringWithFormat:@"flutter.hero_slot_%d", s];
            id raw = defs[key];
            if (!raw) continue;
            [out appendFormat:@"\n--- %@ ---\n", key];
            if ([raw isKindOfClass:[NSString class]]) {
                NSData *d = [(NSString *)raw dataUsingEncoding:NSUTF8StringEncoding];
                id json = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
                if (json) {
                    NSData *pretty = [NSJSONSerialization dataWithJSONObject:json options:NSJSONWritingPrettyPrinted error:nil];
                    NSString *pStr = pretty ? [[NSString alloc] initWithData:pretty encoding:NSUTF8StringEncoding] : nil;
                    [out appendFormat:@"%@\n", pStr ?: raw];
                } else {
                    [out appendFormat:@"%@\n", raw];
                }
            } else {
                [out appendFormat:@"%@\n", raw];
            }
        }

        [out appendString:@"\n=== Other Game Keys ===\n"];
        NSArray *keys = [defs.allKeys sortedArrayUsingSelector:@selector(compare:)];
        for (NSString *k in keys) {
            if ([k hasPrefix:@"Apple"] || [k hasPrefix:@"NS"] || [k hasPrefix:@"AK"] || [k hasPrefix:@"WebKit"]) continue;
            if ([k hasPrefix:@"flutter.hero_slot_"]) continue;
            NSString *valStr = [[defs[k] description] stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
            if (valStr.length > 140) valStr = [[valStr substringToIndex:140] stringByAppendingString:@"..."];
            [out appendFormat:@"• %@ = %@\n", k, valStr];
        }

        NSFileManager *fm = NSFileManager.defaultManager;
        NSArray<NSString *> *roots = @[
            NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject ?: @"",
            NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES).firstObject ?: @""
        ];
        [out appendString:@"\n=== Local Save Files ===\n"];
        for (NSString *root in roots) {
            if (!root.length) continue;
            NSDirectoryEnumerator *en = [fm enumeratorAtPath:root];
            NSString *rel = nil;
            while ((rel = [en nextObject])) {
                NSString *full = [root stringByAppendingPathComponent:rel];
                NSDictionary *attrs = [fm attributesOfItemAtPath:full error:nil];
                if ([attrs[NSFileType] isEqualToString:NSFileTypeRegular]) {
                    [out appendFormat:@"• %@ (%llu bytes)\n", rel, [attrs[NSFileSize] unsignedLongLongValue]];
                }
            }
        }

        [out appendString:@"\n=== Loaded App Images ===\n"];
        uint32_t cnt = _dyld_image_count();
        for (uint32_t i = 0; i < cnt; i++) {
            const char *nm = _dyld_get_image_name(i);
            if (!nm) continue;
            if (strstr(nm, ".app/")) {
                const char *base = strrchr(nm, '/');
                [out appendFormat:@"• %-24s slide=0x%lx\n", base ? base + 1 : nm, (long)_dyld_get_image_vmaddr_slide(i)];
            }
        }

        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *path = [docs stringByAppendingPathComponent:@"astrix_save_dump.txt"];
        [out writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];

        dispatch_async(dispatch_get_main_queue(), ^{
            self.lastReport = out;
            self.logView.text = out;
        });
    });
}

- (void)runHeapFirst { [self runHeapWithNext:NO]; }
- (void)runHeapNext  { [self runHeapWithNext:YES]; }

- (void)runHeapWithNext:(BOOL)next {
    [self.heapInput resignFirstResponder];
    double targetD = self.heapInput.text.doubleValue;
    int64_t targetI = self.heapInput.text.longLongValue;
    HeapScanType type = static_cast<HeapScanType>(self.typeSeg.selectedSegmentIndex);
    NSString *tName = [self.typeSeg titleForSegmentAtIndex:type];
    self.logView.text = [NSString stringWithFormat:@"Heap %@ (%@) scan for %@...\n", next ? @"NEXT" : @"FIRST", tName, self.heapInput.text];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        auto hits = ScanHeap(targetD, targetI, type, next);
        NSMutableString *out = [NSMutableString stringWithFormat:@"Found %zu %@ matches:\n", hits.size(), tName];
        for (size_t i = 0; i < hits.size() && i < 100; i++) {
            [out appendFormat:@"  0x%lx\n", (unsigned long)hits[i]];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            self.lastReport = out;
            self.logView.text = out;
        });
    });
}

- (void)runHeapSet {
    [self.heapInput resignFirstResponder];
    if (gHeapCandidates.empty() || gHeapCandidates.size() > 500) {
        self.logView.text = [NSString stringWithFormat:@"Filter to <= 500 matches first (currently %zu).", gHeapCandidates.size()];
        return;
    }
    double targetD = self.heapInput.text.doubleValue;
    int64_t targetI = self.heapInput.text.longLongValue;
    HeapScanType type = static_cast<HeapScanType>(self.typeSeg.selectedSegmentIndex);
    size_t written = WriteHeapValue(targetD, targetI, type);
    self.logView.text = [NSString stringWithFormat:@"Wrote %@ to %zu / %zu addresses.", self.heapInput.text, written, gHeapCandidates.size()];
}

- (void)copyReport {
    if (self.lastReport.length) {
        UIPasteboard.generalPasteboard.string = self.lastReport;
    }
}

@end

__attribute__((constructor))
static void OffsetFinderEntry(void) {
    [NSNotificationCenter.defaultCenter addObserverForName:UIApplicationDidBecomeActiveNotification
                                                    object:nil
                                                     queue:NSOperationQueue.mainQueue
                                                usingBlock:^(__unused NSNotification *note) {
        [[AstrixOffsetFinderVC shared] attach];
    }];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [[AstrixOffsetFinderVC shared] attach];
    });
}
