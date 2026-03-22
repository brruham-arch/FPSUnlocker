#include <jni.h>
#include <android/log.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <unistd.h>
#include <stdint.h>
#include <time.h>

#define TAG "FPSUnlocker"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  TAG, __VA_ARGS__)

#define TARGET_FPS  120  // ganti ke 60, 90, 120 sesuai keinginan

static void writeLog(const char* msg) {
    FILE* f = fopen("/sdcard/fpsunlocker.log", "a");
    if (f) { fprintf(f, "%s\n", msg); fclose(f); }
}

// ── Cari base library ─────────────────────────────────────────
static uintptr_t getLibBase(const char* name) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    uintptr_t base = (uintptr_t)-1;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, name)) continue;
        uintptr_t s = (uintptr_t)strtoul(line, nullptr, 16);
        if (s < base) base = s;
    }
    fclose(f);
    return (base == (uintptr_t)-1) ? 0 : base;
}

// ── Patch helper ──────────────────────────────────────────────
static bool patchMem(uintptr_t addr, const uint8_t* patch, size_t len) {
    uintptr_t page = addr & ~((uintptr_t)(getpagesize()-1));
    if (mprotect((void*)page, getpagesize(), PROT_READ|PROT_WRITE|PROT_EXEC) != 0)
        return false;
    memcpy((void*)addr, patch, len);
    __builtin___clear_cache((char*)addr, (char*)(addr + len));
    mprotect((void*)page, getpagesize(), PROT_READ|PROT_EXEC);
    return true;
}

// ── Hook: GetBestRefreshRate ──────────────────────────────────
// offset 0x5E5025, size 4 bytes
// Fungsi ini return uint → kita patch jadi: MOV R0, #120; BX LR
// Thumb-2: MOV R0, #120 = 78 20 (MOVS R0, #0x78)
//          BX LR        = 70 47
static void hookGetBestRefreshRate(uintptr_t gtasaBase) {
    uintptr_t addr = gtasaBase + 0x5E5024; // strip thumb bit

    // MOVS R0, #120 (0x78) = 78 20
    // BX LR                = 70 47
    uint8_t patch[] = { 0x78, 0x20, 0x70, 0x47 };

    char buf[128];
    snprintf(buf, sizeof(buf), "[GetBestRefreshRate] addr=0x%x patching to return %d",
        (unsigned)(addr+1), TARGET_FPS);
    writeLog(buf);

    if (patchMem(addr, patch, sizeof(patch))) {
        writeLog("[GetBestRefreshRate] PATCHED OK");
    } else {
        writeLog("[GetBestRefreshRate] FAILED");
    }
}

// ── Hook: Java SetRefreshRate ─────────────────────────────────
// Intercept JNI call dan force value ke 120
static void (*orig_SetRefreshRate)(JNIEnv*, jclass, jint) = nullptr;

static void hooked_SetRefreshRate(JNIEnv* env, jclass clazz, jint rate) {
    char buf[64];
    snprintf(buf, sizeof(buf), "[SetRefreshRate] original=%d, forcing=%d", rate, TARGET_FPS);
    writeLog(buf);

    // Force ke target FPS
    if (orig_SetRefreshRate) {
        orig_SetRefreshRate(env, clazz, TARGET_FPS);
    }
}

// ── Hook: OS_ScreenSetRefresh ─────────────────────────────────
// offset 0x268D65 (Thumb), size 2
static void (*orig_OSSetRefresh)(unsigned int) = nullptr;

static void hooked_OSSetRefresh(unsigned int rate) {
    char buf[64];
    snprintf(buf, sizeof(buf), "[OS_ScreenSetRefresh] original=%u, forcing=%u", rate, TARGET_FPS);
    writeLog(buf);
    if (orig_OSSetRefresh) {
        orig_OSSetRefresh(TARGET_FPS);
    }
}

// ── Patch trampoline untuk non-JNI hooks ─────────────────────
static bool patchThumb(uintptr_t addr, void* hookFn, void** origFn) {
    uintptr_t raw = addr & ~1u;
    if (origFn) *origFn = (void*)(raw | 1u);

    uintptr_t hookAddr = (uintptr_t)hookFn & ~1u;
    // LDR.W PC, [PC, #0] + addr
    uint32_t patch[2];
    patch[0] = 0xF000F8DF;
    patch[1] = (uint32_t)hookAddr | 1u;

    uintptr_t page = raw & ~((uintptr_t)(getpagesize()-1));
    if (mprotect((void*)page, getpagesize()*2, PROT_READ|PROT_WRITE|PROT_EXEC) != 0)
        return false;
    memcpy((void*)raw, patch, 8);
    __builtin___clear_cache((char*)raw, (char*)(raw + 8));
    mprotect((void*)page, getpagesize()*2, PROT_READ|PROT_EXEC);
    return true;
}

// ── Main Init ─────────────────────────────────────────────────
__attribute__((constructor))
static void onLoad() {
    LOGI("FPSUnlocker loaded! Target: %d FPS", TARGET_FPS);
    writeLog("=== FPSUnlocker START ===");

    char buf[128];
    snprintf(buf, sizeof(buf), "[Config] Target FPS = %d", TARGET_FPS);
    writeLog(buf);

    // Tunggu libGTASA load
    uintptr_t gtasaBase = 0;
    for (int i = 0; i < 30 && !gtasaBase; i++) {
        gtasaBase = getLibBase("libGTASA.so");
        if (!gtasaBase) usleep(200000);
    }

    if (!gtasaBase) {
        writeLog("[Init] libGTASA.so NOT FOUND!");
        return;
    }

    snprintf(buf, sizeof(buf), "[Init] libGTASA.so base = 0x%x", (unsigned)gtasaBase);
    writeLog(buf);

    // 1. Patch GetBestRefreshRate → return TARGET_FPS
    hookGetBestRefreshRate(gtasaBase);

    // 2. Hook OS_ScreenSetRefresh
    uintptr_t osRefreshAddr = gtasaBase + 0x268D64; // Thumb addr
    snprintf(buf, sizeof(buf), "[OS_ScreenSetRefresh] addr=0x%x", (unsigned)(osRefreshAddr+1));
    writeLog(buf);
    if (patchThumb(osRefreshAddr | 1, (void*)hooked_OSSetRefresh, (void**)&orig_OSSetRefresh)) {
        writeLog("[OS_ScreenSetRefresh] hooked OK");
    } else {
        writeLog("[OS_ScreenSetRefresh] FAILED");
    }

    // 3. Hook Java SetRefreshRate via dlsym (lebih aman)
    void* sampLib = dlopen("libsamp.so", RTLD_NOLOAD | RTLD_GLOBAL);
    if (sampLib) {
        void* fn = dlsym(sampLib, "Java_com_arizona_game_GTASA_SetRefreshRate");
        if (fn) {
            snprintf(buf, sizeof(buf), "[Java_SetRefreshRate] found at 0x%x", (unsigned)fn);
            writeLog(buf);
            if (patchThumb((uintptr_t)fn, (void*)hooked_SetRefreshRate, (void**)&orig_SetRefreshRate)) {
                writeLog("[Java_SetRefreshRate] hooked OK");
            }
        } else {
            writeLog("[Java_SetRefreshRate] dlsym FAILED");
        }
    } else {
        writeLog("[Java_SetRefreshRate] libsamp not loaded yet");
    }

    writeLog("[Init] FPSUnlocker siap!");
}
