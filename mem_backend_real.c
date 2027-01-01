/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026-2027 DreamerMist
 * MemToolShell - https://github.com/DreamerMist-gif/MemToolShell
 */
/*
 * mem_backend_real.c (Merged Version)
 *
 * 合并自两版真实后端实现的优点：
 *   - Win32 兼容性：IsWow64Process2 动态检测 + IsWow64Process 回退
 *   - 进程枚举：EnumWindows 将有可见窗口的进程排在前面
 *   - 模块枚举：Toolhelp（含 TH32CS_SNAPMODULE32 与重试）+ K32EnumProcessModulesEx 动态回退
 *   - 数值扫描：默认仅扫可写区，256KB 分块，NaN 过滤，相对/绝对自适应浮点容差，达到上限提前终止
 *   - 指针扫描：按层 BFS + 去重 + 二分查找区间，命中模块静态区后仍继续回溯多级静态链
 *   - 跨进程写入：失败时临时放开页保护重试，写入后立即恢复原始页保护（oldProt）
 *
 * 编译时用本文件替换 mem_backend_stub.c 即可，无需改动 main_win32.c / config_store.c。
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mem_backend.h"
#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <math.h>
#include <wchar.h>

#ifndef TH32CS_SNAPMODULE32
#define TH32CS_SNAPMODULE32 0x00000010
#endif

#ifndef IMAGE_FILE_MACHINE_ARM64
#define IMAGE_FILE_MACHINE_ARM64 0xAA64
#endif

#ifndef MT_MAX_OFFSETS
#define MT_MAX_OFFSETS 16
#endif

#define SCAN_CHUNK              (256 * 1024)
#define PTR_SCAN_CHUNK          (256 * 1024)
#define SCAN_CAND_CAP           4000000      /* 候选地址上限（约 64MB） */
#define PTR_NODE_CAP            80000        /* 每层回溯节点上限 */
#define FLOAT_TOL               0.01         /* 浮点/双精度扫描最小容差 */

/* 如需在指针扫描时也扫描只读区（如 .rdata 虚表/常量指针表），改为 1 */
#define PTR_SCAN_INCLUDE_RO     0

typedef struct {
    wchar_t  name[MT_MAX_MODULE];
    uint64_t base;
    uint64_t size;
} ModInfo;

typedef struct {
    uint64_t addr;
    int32_t  offs[MT_MAX_OFFSETS];   /* 按“从基址到目标”的正向解引用顺序排列 */
    int      n;
} PtrNode;

struct BackendCtx {
    bool     attached;
    bool     is_64bit;
    uint32_t pid;
    wchar_t  exe_name[MT_MAX_NAME];
    wchar_t  last_err[256];
    HANDLE   hproc;

    ModInfo* mods;
    int      mod_count;

    ValueItem* cand;
    int        cand_count;
    int        cand_cap;
};

/* ------------------------------------------------------------------ 工具 */

static void set_err(BackendCtx* ctx, const wchar_t* fmt, ...) {
    if (!ctx) return;
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf(ctx->last_err, 255, fmt, ap);
    va_end(ap);
    ctx->last_err[255] = L'\0';
}

static void copy_w(wchar_t* dst, int cap, const wchar_t* src) {
    if (cap <= 0) return;
    if (!src) { dst[0] = L'\0'; return; }
    wcsncpy(dst, src, (size_t)(cap - 1));
    dst[cap - 1] = L'\0';
}

#if PTR_SCAN_INCLUDE_RO
static bool region_readable(const MEMORY_BASIC_INFORMATION* mbi) {
    if (mbi->State != MEM_COMMIT) return false;
    if (mbi->Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    DWORD p = mbi->Protect & 0xFF;
    return p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY ||
           p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}
#endif

static bool region_writable(const MEMORY_BASIC_INFORMATION* mbi) {
    if (mbi->State != MEM_COMMIT) return false;
    if (mbi->Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    DWORD p = mbi->Protect & 0xFF;
    return p == PAGE_READWRITE || p == PAGE_WRITECOPY ||
           p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

static uint64_t scan_addr_limit(const BackendCtx* ctx) {
    return ctx->is_64bit ? 0x7FFFFFFF0000ULL : 0x100000000ULL;
}

static size_t val_type_size(ValType type) {
    return (type == VAL_DOUBLE) ? 8 : 4;
}

static bool decode_value(const uint8_t* p, ValType type, double* out) {
    if (type == VAL_INT32) {
        int32_t v;
        memcpy(&v, p, 4);
        *out = (double)v;
        return true;
    }
    if (type == VAL_FLOAT) {
        float f;
        memcpy(&f, p, 4);
        if (!isfinite(f)) return false;
        *out = (double)f;
        return true;
    }
    double d;
    memcpy(&d, p, 8);
    if (!isfinite(d)) return false;
    *out = d;
    return true;
}

static bool value_match(ValType type, double v, double target) {
    if (type == VAL_INT32) return (int32_t)v == (int32_t)target;
    double tol = fabs(target) * 1e-6;
    if (tol < FLOAT_TOL) tol = FLOAT_TOL;
    return fabs(v - target) <= tol;
}

/* ------------------------------------------------------------------ 生命周期 */

static void clear_scan(BackendCtx* ctx) {
    if (!ctx) return;
    free(ctx->cand);
    ctx->cand = NULL;
    ctx->cand_count = 0;
    ctx->cand_cap = 0;
}

static void free_modules(BackendCtx* ctx) {
    if (!ctx) return;
    free(ctx->mods);
    ctx->mods = NULL;
    ctx->mod_count = 0;
}

BackendCtx* backend_create(void) {
    BackendCtx* ctx = (BackendCtx*)calloc(1, sizeof(BackendCtx));
    if (ctx) set_err(ctx, L"就绪");
    return ctx;
}

void backend_destroy(BackendCtx* ctx) {
    if (!ctx) return;
    backend_detach(ctx);
    free(ctx);
}

const wchar_t* backend_last_error(const BackendCtx* ctx) {
    return ctx ? ctx->last_err : L"";
}

/* ------------------------------------------------------------------ 进程枚举与附加 */

typedef struct {
    ProcInfo info;
    int      has_win;
} ProcTmp;

typedef struct {
    ProcTmp* arr;
    int      count;
} WinMarkCtx;

static BOOL CALLBACK mark_window_pid_cb(HWND h, LPARAM lp) {
    if (!IsWindowVisible(h)) return TRUE;
    if (GetWindowTextLengthW(h) <= 0) return TRUE;
    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);
    WinMarkCtx* wc = (WinMarkCtx*)lp;
    for (int i = 0; i < wc->count; i++) {
        if (wc->arr[i].info.pid == pid) {
            wc->arr[i].has_win = 1;
            break;
        }
    }
    return TRUE;
}

static int cmp_proc(const void* a, const void* b) {
    const ProcTmp* pa = (const ProcTmp*)a;
    const ProcTmp* pb = (const ProcTmp*)b;
    /* 有可见窗口的进程排前，其次按进程名排序 */
    if (pa->has_win != pb->has_win) return pb->has_win - pa->has_win;
    int r = _wcsicmp(pa->info.exe_name, pb->info.exe_name);
    if (r != 0) return r;
    return (pa->info.pid < pb->info.pid) ? -1 : (pa->info.pid > pb->info.pid) ? 1 : 0;
}

int backend_list_processes(BackendCtx* ctx, ProcInfo* out, int max_count) {
    if (!ctx || !out || max_count <= 0) return 0;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        set_err(ctx, L"创建进程快照失败 (错误码 %lu)", (unsigned long)GetLastError());
        return 0;
    }

    ProcTmp* all = NULL;
    int count = 0, cap = 0;
    PROCESSENTRY32W pe;
    ZeroMemory(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0) continue;
            if (count >= cap) {
                int ncap = cap > 0 ? cap * 2 : 256;
                ProcTmp* np = (ProcTmp*)realloc(all, (size_t)ncap * sizeof(ProcTmp));
                if (!np) break;
                all = np;
                cap = ncap;
            }
            ZeroMemory(&all[count], sizeof(ProcTmp));
            all[count].info.pid = pe.th32ProcessID;
            copy_w(all[count].info.exe_name, MT_MAX_NAME, pe.szExeFile);
            count++;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    if (count > 0) {
        WinMarkCtx wc = { all, count };
        EnumWindows(mark_window_pid_cb, (LPARAM)&wc);
    }
    if (count > 1) qsort(all, (size_t)count, sizeof(ProcTmp), cmp_proc);

    int n = (count < max_count) ? count : max_count;
    for (int i = 0; i < n; i++) out[i] = all[i].info;
    free(all);

    if (n == 0) set_err(ctx, L"未枚举到进程");
    else set_err(ctx, L"已枚举 %d 个进程", n);
    return n;
}

static bool detect_target_64(HANDLE h, bool is64_self, bool* out64) {
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (k32) {
        typedef BOOL (WINAPI *PFN_IsWow64Process2)(HANDLE, USHORT*, USHORT*);
        PFN_IsWow64Process2 fn = (PFN_IsWow64Process2)(void*)GetProcAddress(k32, "IsWow64Process2");
        if (fn) {
            USHORT procMachine = 0, nativeMachine = 0;
            if (fn(h, &procMachine, &nativeMachine)) {
                if (procMachine == IMAGE_FILE_MACHINE_UNKNOWN) {
                    *out64 = (nativeMachine == IMAGE_FILE_MACHINE_AMD64 ||
                              nativeMachine == IMAGE_FILE_MACHINE_ARM64);
                } else {
                    *out64 = (procMachine == IMAGE_FILE_MACHINE_AMD64 ||
                              procMachine == IMAGE_FILE_MACHINE_ARM64);
                }
                return true;
            }
        }
    }
    BOOL wow = FALSE;
    if (!IsWow64Process(h, &wow)) return false;
    *out64 = is64_self ? !wow : false;
    return true;
}

typedef struct {
    LPVOID lpBaseOfDll;
    DWORD  SizeOfImage;
    LPVOID EntryPoint;
} MY_MODULEINFO;

static bool mod_push(BackendCtx* ctx, int* cap, const wchar_t* name, uint64_t base, uint64_t size) {
    if (ctx->mod_count >= *cap) {
        int ncap = (*cap > 0) ? (*cap * 2) : 64;
        ModInfo* np = (ModInfo*)realloc(ctx->mods, (size_t)ncap * sizeof(ModInfo));
        if (!np) return false;
        ctx->mods = np;
        *cap = ncap;
    }
    ModInfo* m = &ctx->mods[ctx->mod_count++];
    ZeroMemory(m, sizeof(*m));
    copy_w(m->name, MT_MAX_MODULE, name);
    m->base = base;
    m->size = size;
    return true;
}

static bool enum_modules_psapi(BackendCtx* ctx, int* cap) {
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return false;
    typedef BOOL (WINAPI *PFN_EnumProcessModulesEx)(HANDLE, HMODULE*, DWORD, LPDWORD, DWORD);
    typedef DWORD (WINAPI *PFN_GetModuleBaseNameW)(HANDLE, HMODULE, LPWSTR, DWORD);
    typedef BOOL (WINAPI *PFN_GetModuleInformation)(HANDLE, HMODULE, LPVOID, DWORD);
    PFN_EnumProcessModulesEx fnEnum = (PFN_EnumProcessModulesEx)(void*)GetProcAddress(k32, "K32EnumProcessModulesEx");
    PFN_GetModuleBaseNameW   fnName = (PFN_GetModuleBaseNameW)(void*)GetProcAddress(k32, "K32GetModuleBaseNameW");
    PFN_GetModuleInformation fnInfo = (PFN_GetModuleInformation)(void*)GetProcAddress(k32, "K32GetModuleInformation");
    if (!fnEnum || !fnName || !fnInfo) return false;

    HMODULE hmods[2048];
    DWORD needed = 0;
    if (!fnEnum(ctx->hproc, hmods, (DWORD)sizeof(hmods), &needed, 0x03 /* LIST_MODULES_ALL */)) return false;
    int count = (int)(needed / sizeof(HMODULE));
    if (count > 2048) count = 2048;
    for (int i = 0; i < count; i++) {
        wchar_t name[MT_MAX_MODULE];
        if (fnName(ctx->hproc, hmods[i], name, MT_MAX_MODULE) == 0) continue;
        MY_MODULEINFO mi;
        ZeroMemory(&mi, sizeof(mi));
        if (!fnInfo(ctx->hproc, hmods[i], &mi, sizeof(mi))) continue;
        if (!mod_push(ctx, cap, name, (uint64_t)(uintptr_t)mi.lpBaseOfDll, (uint64_t)mi.SizeOfImage)) break;
    }
    return ctx->mod_count > 0;
}

static bool enum_modules(BackendCtx* ctx) {
    free_modules(ctx);
    int cap = 0;

    HANDLE snap = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 8; attempt++) {
        snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, ctx->pid);
        if (snap != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_BAD_LENGTH) break;
        Sleep(2);
    }

    bool toolhelp_ok = false;
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me;
        ZeroMemory(&me, sizeof(me));
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            toolhelp_ok = true;
            do {
                if (!mod_push(ctx, &cap, me.szModule,
                              (uint64_t)(uintptr_t)me.modBaseAddr,
                              (uint64_t)me.modBaseSize)) break;
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }

    if (!toolhelp_ok || ctx->mod_count == 0) {
        free_modules(ctx);
        cap = 0;
        if (!enum_modules_psapi(ctx, &cap)) {
            free_modules(ctx);
            return false;
        }
    }
    return ctx->mod_count > 0;
}

bool backend_attach(BackendCtx* ctx, uint32_t pid, const wchar_t* exe_name, bool* out_is_64bit) {
    if (!ctx || pid == 0) return false;
    backend_detach(ctx);

    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
                           PROCESS_VM_READ | PROCESS_VM_WRITE, FALSE, pid);
    if (!h) {
        h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION |
                        PROCESS_VM_READ | PROCESS_VM_WRITE, FALSE, pid);
    }
    if (!h) {
        set_err(ctx, L"打开目标进程失败 (PID %u，错误码 %lu，可能需要管理员权限)",
                pid, (unsigned long)GetLastError());
        return false;
    }

    bool is64 = false;
    if (!detect_target_64(h, sizeof(void*) == 8, &is64)) {
        DWORD e = GetLastError();
        CloseHandle(h);
        set_err(ctx, L"检测目标位宽失败 (错误码 %lu)", (unsigned long)e);
        return false;
    }

    ctx->hproc = h;
    ctx->pid = pid;
    ctx->is_64bit = is64;
    ctx->attached = true;
    copy_w(ctx->exe_name, MT_MAX_NAME, exe_name);
    clear_scan(ctx);

    if (!enum_modules(ctx)) {
        set_err(ctx, L"已附加 PID %u，但枚举模块失败（指针链功能不可用）", pid);
    } else {
        set_err(ctx, L"已附加 %ls (PID %u，%ls，模块 %d 个)",
                ctx->exe_name[0] ? ctx->exe_name : L"目标", pid,
                is64 ? L"64-bit" : L"32-bit", ctx->mod_count);
    }
    if (out_is_64bit) *out_is_64bit = is64;
    return true;
}

void backend_detach(BackendCtx* ctx) {
    if (!ctx) return;
    if (ctx->hproc) {
        CloseHandle(ctx->hproc);
        ctx->hproc = NULL;
    }
    free_modules(ctx);
    clear_scan(ctx);
    ctx->attached = false;
    ctx->pid = 0;
    ctx->is_64bit = false;
    ctx->exe_name[0] = L'\0';
    set_err(ctx, L"已断开");
}

bool backend_is_attached(const BackendCtx* ctx) {
    return ctx && ctx->attached && ctx->hproc != NULL;
}

bool backend_is_64bit(const BackendCtx* ctx) {
    return ctx && ctx->is_64bit;
}

/* ------------------------------------------------------------------ 数值扫描 */

static bool cand_push(BackendCtx* ctx, uint64_t addr, double value) {
    if (ctx->cand_count >= ctx->cand_cap) {
        if (ctx->cand_cap >= SCAN_CAND_CAP) return false;
        int ncap = (ctx->cand_cap > 0) ? (ctx->cand_cap * 2) : 4096;
        if (ncap > SCAN_CAND_CAP) ncap = SCAN_CAND_CAP;
        ValueItem* np = (ValueItem*)realloc(ctx->cand, (size_t)ncap * sizeof(ValueItem));
        if (!np) return false;
        ctx->cand = np;
        ctx->cand_cap = ncap;
    }
    ctx->cand[ctx->cand_count].addr = addr;
    ctx->cand[ctx->cand_count].value = value;
    ctx->cand_count++;
    return true;
}

static int scan_region(BackendCtx* ctx, uint64_t base, uint64_t size, ValType type,
                       double target, uint8_t* buf, bool* truncated) {
    int step = (int)val_type_size(type);
    int found = 0;
    uint64_t pos = base;
    uint64_t end = base + size;

    while (pos < end && !(*truncated)) {
        SIZE_T want = (SIZE_T)((end - pos) > SCAN_CHUNK ? SCAN_CHUNK : (end - pos));
        SIZE_T got = 0;
        BOOL ok = ReadProcessMemory(ctx->hproc, (LPCVOID)(uintptr_t)pos, buf, want, &got);
        if (got == 0) {
            if (!ok) { pos += want; continue; }
            break;
        }
        uint64_t chunk_end = pos + got;
        uint64_t a = (pos + (uint64_t)step - 1) & ~((uint64_t)step - 1);
        for (; a + (uint64_t)step <= chunk_end; a += (uint64_t)step) {
            double v = 0.0;
            if (!decode_value(buf + (size_t)(a - pos), type, &v)) continue;
            if (!value_match(type, v, target)) continue;
            if (!cand_push(ctx, a, v)) {
                *truncated = true;
                break;
            }
            found++;
        }
        pos += got;
    }
    return found;
}

int backend_scan_first(BackendCtx* ctx, ValType type, double target, ValueItem* out, int max_out) {
    if (!ctx || !backend_is_attached(ctx)) {
        if (ctx) set_err(ctx, L"请先附加目标进程");
        return -1;
    }
    clear_scan(ctx);

    uint8_t* buf = (uint8_t*)malloc(SCAN_CHUNK);
    if (!buf) { set_err(ctx, L"内存不足"); return -1; }

    uint64_t limit = scan_addr_limit(ctx);
    uint64_t a = 0;
    bool truncated = false;
    int total = 0;

    while (a < limit && !truncated) {
        MEMORY_BASIC_INFORMATION mbi;
        SIZE_T r = VirtualQueryEx(ctx->hproc, (LPCVOID)(uintptr_t)a, &mbi, sizeof(mbi));
        if (r == 0) {
            if (!ctx->is_64bit && a >= 0xFFFF0000ULL) break;
            a += 0x1000;
            continue;
        }
        uint64_t base = (uint64_t)(uintptr_t)mbi.BaseAddress;
        uint64_t size = (uint64_t)mbi.RegionSize;
        if (size == 0) break;
        uint64_t next = base + size;
        if (next <= a) break;

        /* 仅扫描可写区域，避免代码段/只读常量区干扰候选结果 */
        if (region_writable(&mbi)) {
            int f = scan_region(ctx, base, size, type, target, buf, &truncated);
            if (total > INT32_MAX - f) total = INT32_MAX;
            else total += f;
        }
        a = next;
    }
    free(buf);

    if (out && max_out > 0 && ctx->cand_count > 0) {
        int n = (ctx->cand_count < max_out) ? ctx->cand_count : max_out;
        memcpy(out, ctx->cand, (size_t)n * sizeof(ValueItem));
    }
    set_err(ctx, truncated ? L"首次扫描命中 %d 条（已达上限 %d，提前结束）"
                           : L"首次扫描命中 %d 条", total, SCAN_CAND_CAP);
    return total;
}

int backend_scan_next(BackendCtx* ctx, ValType type, double target, ValueItem* out, int max_out) {
    if (!ctx || !backend_is_attached(ctx)) {
        if (ctx) set_err(ctx, L"请先附加目标进程");
        return -1;
    }
    if (ctx->cand_count <= 0) {
        set_err(ctx, L"请先执行首次扫描");
        return 0;
    }

    size_t sz = val_type_size(type);
    int kept = 0;
    for (int i = 0; i < ctx->cand_count; i++) {
        uint8_t buf[8];
        SIZE_T got = 0;
        uint64_t addr = ctx->cand[i].addr;
        if (!ReadProcessMemory(ctx->hproc, (LPCVOID)(uintptr_t)addr, buf, sz, &got) || got < sz) {
            continue;
        }
        double v = 0.0;
        if (!decode_value(buf, type, &v)) continue;
        if (!value_match(type, v, target)) continue;
        ctx->cand[kept].addr = addr;
        ctx->cand[kept].value = v;
        kept++;
    }
    ctx->cand_count = kept;

    if (out && max_out > 0 && kept > 0) {
        int n = (kept < max_out) ? kept : max_out;
        memcpy(out, ctx->cand, (size_t)n * sizeof(ValueItem));
    }
    set_err(ctx, L"二次过滤剩余 %d 条", kept);
    return kept;
}

void backend_scan_reset(BackendCtx* ctx) {
    if (!ctx) return;
    clear_scan(ctx);
    set_err(ctx, L"扫描结果已清空");
}

int backend_scan_count(const BackendCtx* ctx) {
    return ctx ? ctx->cand_count : 0;
}

/* ------------------------------------------------------------------ 指针链回溯 (BFS) */

static const ModInfo* find_module(const BackendCtx* ctx, const wchar_t* name) {
    if (!ctx || !name || !ctx->mods) return NULL;
    for (int i = 0; i < ctx->mod_count; i++) {
        if (_wcsicmp(ctx->mods[i].name, name) == 0) return &ctx->mods[i];
    }
    return NULL;
}

typedef struct {
    BackendCtx*   ctx;
    PtrNode*      nodes;
    int           node_count;
    PtrNode*      next;
    int           next_count;
    int           next_cap;
    PointerChain* out;
    int           out_count;
    int           max_out;
    int           total_out;
    int           max_total;
    int           sys_count;
    int           sys_cap;
    int           game_count;
    bool          align4_only;
    PtrChunkFlushFn on_flush;
    void*         flush_user;
    int           flush_count;
    PtrProgressFn on_progress;
    void*         progress_user;
    volatile long* cancel_flag;
    int           cur_level;
    uint64_t      mod_min_base;
    uint64_t      mod_max_end;
    DWORD         last_prog_ms;
    bool          cancelled;
    uint32_t      max_off;
    int           max_depth;
    int           ptr_size;
    uint64_t      min_node_addr;
    uint64_t      max_node_addr;
    uint64_t      addr_limit;
    bool          full;
    bool          truncated;
} PtrScan;

static int cmp_node(const void* a, const void* b) {
    const PtrNode* pa = (const PtrNode*)a;
    const PtrNode* pb = (const PtrNode*)b;
    if (pa->addr < pb->addr) return -1;
    if (pa->addr > pb->addr) return 1;
    if (pa->n < pb->n) return -1;
    if (pa->n > pb->n) return 1;
    for (int i = 0; i < pa->n; i++) {
        if (pa->offs[i] < pb->offs[i]) return -1;
        if (pa->offs[i] > pb->offs[i]) return 1;
    }
    return 0;
}

static int node_lower_bound(const PtrNode* arr, int n, uint64_t addr) {
    int lo = 0, hi = n;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (arr[mid].addr < addr) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static bool is_sys_mod(const wchar_t* name) {
    if (!name || !name[0]) return false;
    static const wchar_t* const prefixes[] = {
        L"System", L"mscorlib", L"Windows", L"Microsoft", L"clr", L"Presentation",
        L"ntdll", L"kernel32", L"kernelbase", L"user32", L"gdi32", L"win32u",
        L"ucrtbase", L"msvcrt", L"vcruntime", L"msvcp", L"advapi32", L"shell32",
        L"ole32", L"oleaut32", L"combase", L"rpcrt4", L"ws2_32", L"crypt32",
        L"d3d", L"dxgi", L"dwrite", L"mscoree", L"steam_api", L"shlwapi",
        L"shcore", L"cfgmgr32", L"bcrypt", L"sechost", L"imm32", L"uxtheme",
        L"gdiplus", L"dwmapi", L"version", L"dbghelp", L"iphlpapi", L"winmm",
        L"wldap32", L"normaliz", L"psapi", L"wtsapi32", L"secur32", L"sspicli",
        NULL
    };
    for (int i = 0; prefixes[i]; i++) {
        size_t len = wcslen(prefixes[i]);
        if (_wcsnicmp(name, prefixes[i], len) == 0) return true;
    }
    return false;
}

static void ps_store_chain(PtrScan* ps, const ModInfo* m, uint64_t loc, const PtrNode* child, bool is_sys) {
    if (is_sys && ps->sys_count >= ps->sys_cap) return;
    if (ps->out_count >= ps->max_out) {
        if (ps->on_flush) {
            if (!ps->on_flush(ps->out, ps->out_count, ps->flush_user)) {
                ps->full = true;
                return;
            }
            ps->flush_count++;
            ps->out_count = 0;
        } else {
            ps->full = true;
            return;
        }
    }
    if (ps->max_total > 0 && ps->total_out >= ps->max_total) {
        ps->full = true;
        return;
    }
    PointerChain* c = &ps->out[ps->out_count++];
    ZeroMemory(c, sizeof(*c));
    copy_w(c->module_name, MT_MAX_MODULE, m->name);
    c->base_offset = loc - m->base;
    c->offset_count = child->n;
    memcpy(c->offsets, child->offs, (size_t)child->n * sizeof(int32_t));
    ps->total_out++;
    if (is_sys) ps->sys_count++;
    else ps->game_count++;
    if (ps->max_total > 0 && ps->total_out >= ps->max_total) {
        ps->full = true;
    } else if (!ps->on_flush && ps->out_count >= ps->max_out) {
        ps->full = true;
    }
}

static void emit_child(PtrScan* ps, uint64_t loc, uint64_t off, const PtrNode* parent) {
    if (parent->n >= MT_MAX_OFFSETS) return;
    if (ps->align4_only && (off & 3ULL) != 0) return;
    PtrNode child;
    ZeroMemory(&child, sizeof(child));
    child.addr = loc;
    child.n = parent->n + 1;
    child.offs[0] = (int32_t)off;
    if (parent->n > 0) {
        memcpy(child.offs + 1, parent->offs, (size_t)parent->n * sizeof(int32_t));
    }

    BackendCtx* ctx = ps->ctx;
    if (loc >= ps->mod_min_base && loc < ps->mod_max_end) {
        for (int i = 0; i < ctx->mod_count; i++) {
            const ModInfo* m = &ctx->mods[i];
            if (loc >= m->base && loc < m->base + m->size) {
                ps_store_chain(ps, m, loc, &child, is_sys_mod(m->name));
                /* 记录链后仍继续回溯：模块静态变量本身也可能是上一级指针的目标 */
                break;
            }
        }
    }

    if (child.n >= ps->max_depth) return;
    if (ps->next_count >= ps->next_cap) {
        ps->truncated = true;
        return;
    }
    ps->next[ps->next_count++] = child;
}

static void ptr_scan_level(PtrScan* ps, uint8_t* buf) {
    BackendCtx* ctx = ps->ctx;
    uint64_t a = 0;
    int step = ps->ptr_size;

    while (a < ps->addr_limit && !ps->full) {
        MEMORY_BASIC_INFORMATION mbi;
        SIZE_T r = VirtualQueryEx(ctx->hproc, (LPCVOID)(uintptr_t)a, &mbi, sizeof(mbi));
        if (r == 0) {
            if (!ctx->is_64bit && a >= 0xFFFF0000ULL) break;
            a += 0x1000;
            continue;
        }
        uint64_t base = (uint64_t)(uintptr_t)mbi.BaseAddress;
        uint64_t size = (uint64_t)mbi.RegionSize;
        if (size == 0) break;
        uint64_t next_a = base + size;
        if (next_a <= a) break;

#if PTR_SCAN_INCLUDE_RO
        bool match_region = region_readable(&mbi);
#else
        bool match_region = region_writable(&mbi);
#endif
        if (match_region) {
            uint64_t pos = base;
            uint64_t end = base + size;
            while (pos < end && !ps->full) {
                SIZE_T want = (SIZE_T)((end - pos) > PTR_SCAN_CHUNK ? PTR_SCAN_CHUNK : (end - pos));
                SIZE_T got = 0;
                BOOL ok = ReadProcessMemory(ctx->hproc, (LPCVOID)(uintptr_t)pos, buf, want, &got);
                if (got == 0) {
                    if (!ok) { pos += want; continue; }
                    break;
                }
                if (ps->cancel_flag && *ps->cancel_flag) {
                    ps->cancelled = true;
                    ps->full = true;
                    break;
                }
                if (ps->on_progress) {
                    DWORD now = GetTickCount();
                    if (now - ps->last_prog_ms >= 120u) {
                        ps->last_prog_ms = now;
                        ps->on_progress(ps->cur_level, ps->max_depth, ps->total_out,
                                        ps->game_count, ps->sys_count, ps->node_count, ps->progress_user);
                    }
                }
                uint64_t chunk_end = pos + got;
                uint64_t loc = (pos + (uint64_t)step - 1) & ~((uint64_t)step - 1);
                for (; loc + (uint64_t)step <= chunk_end && !ps->full; loc += (uint64_t)step) {
                    uint64_t P;
                    if (step == 8) {
                        memcpy(&P, buf + (size_t)(loc - pos), 8);
                    } else {
                        uint32_t v;
                        memcpy(&v, buf + (size_t)(loc - pos), 4);
                        P = (uint64_t)v;
                    }
                    if (P < 0x10000ULL || P >= ps->addr_limit) continue;
                    if (P > ps->max_node_addr) continue;
                    if (P + (uint64_t)ps->max_off < ps->min_node_addr) continue;

                    int k = node_lower_bound(ps->nodes, ps->node_count, P);
                    uint64_t hi = P + (uint64_t)ps->max_off;
                    for (; k < ps->node_count && ps->nodes[k].addr <= hi && !ps->full; k++) {
                        emit_child(ps, loc, ps->nodes[k].addr - P, &ps->nodes[k]);
                    }
                }
                pos += got;
            }
        }
        a = next_a;
    }
}

int backend_pointer_scan(BackendCtx* ctx, uint64_t target_addr, const PtrScanConfig* cfg,
                         PointerChain* out, int max_out) {
    if (!ctx || !backend_is_attached(ctx)) {
        if (ctx) set_err(ctx, L"请先附加目标进程");
        return -1;
    }
    if (!out || max_out <= 0) return 0;
    if (target_addr < 0x10000ULL) {
        set_err(ctx, L"目标地址无效");
        return -1;
    }
    if (!ctx->mods || ctx->mod_count <= 0) {
        set_err(ctx, L"未获取到目标模块列表，无法回溯指针链");
        return -1;
    }

    int max_depth   = (cfg && cfg->max_depth > 0) ? cfg->max_depth : 4;
    uint32_t max_off = (cfg && cfg->max_offset > 0) ? cfg->max_offset : 0x800;
    int max_results = (cfg && cfg->max_results > 0) ? cfg->max_results : max_out;
    if (max_results > max_out) max_results = max_out;
    if (max_depth > MT_MAX_OFFSETS) max_depth = MT_MAX_OFFSETS;

    if (!ctx->is_64bit && target_addr >= 0x100000000ULL) {
        set_err(ctx, L"目标地址超出 32 位地址空间");
        return -1;
    }

    PtrScan ps;
    ZeroMemory(&ps, sizeof(ps));
    ps.ctx = ctx;
    ps.out = out;
    ps.max_out = max_results;
    ps.align4_only = cfg ? cfg->align4_only : false;
    ps.on_flush = cfg ? cfg->on_flush : NULL;
    ps.flush_user = cfg ? cfg->flush_user : NULL;
    ps.on_progress = cfg ? cfg->on_progress : NULL;
    ps.progress_user = cfg ? cfg->progress_user : NULL;
    ps.cancel_flag = cfg ? cfg->cancel_flag : NULL;
    ps.mod_min_base = UINT64_MAX;
    ps.mod_max_end = 0;
    for (int i = 0; i < ctx->mod_count; i++) {
        uint64_t mb = ctx->mods[i].base;
        uint64_t me = mb + ctx->mods[i].size;
        if (mb < ps.mod_min_base) ps.mod_min_base = mb;
        if (me > ps.mod_max_end) ps.mod_max_end = me;
    }
    if (ps.on_flush) {
        ps.max_total = (cfg && cfg->max_total_results > 0) ? cfg->max_total_results : 2000000;
        ps.sys_cap = 20000;
    } else {
        ps.max_total = max_results;
        ps.sys_cap = (max_results >= 5) ? (max_results / 5) : max_results;
    }
    ps.max_off = max_off;
    ps.max_depth = max_depth;
    ps.ptr_size = ctx->is_64bit ? 8 : 4;
    ps.addr_limit = scan_addr_limit(ctx);
    ps.next_cap = PTR_NODE_CAP;

    ps.nodes = (PtrNode*)malloc((size_t)ps.next_cap * sizeof(PtrNode));
    ps.next  = (PtrNode*)malloc((size_t)ps.next_cap * sizeof(PtrNode));
    uint8_t* buf = (uint8_t*)malloc(PTR_SCAN_CHUNK);
    if (!ps.nodes || !ps.next || !buf) {
        free(ps.nodes); free(ps.next); free(buf);
        set_err(ctx, L"内存不足");
        return -1;
    }

    ps.nodes[0].addr = target_addr;
    ps.nodes[0].n = 0;
    ps.node_count = 1;

    int levels_done = 0;
    for (int lvl = 0; lvl < max_depth && ps.node_count > 0 && !ps.full; lvl++) {
        ps.cur_level = lvl + 1;
        ps.min_node_addr = ps.nodes[0].addr;
        ps.max_node_addr = ps.nodes[ps.node_count - 1].addr;
        ps.next_count = 0;
        if (ps.on_progress) {
            ps.last_prog_ms = GetTickCount();
            ps.on_progress(ps.cur_level, ps.max_depth, ps.total_out,
                            ps.game_count, ps.sys_count, ps.node_count, ps.progress_user);
        }
        ptr_scan_level(&ps, buf);
        levels_done = lvl + 1;

        if (ps.cancelled || ps.next_count <= 0) break;

        qsort(ps.next, (size_t)ps.next_count, sizeof(PtrNode), cmp_node);
        int uniq = 0;
        for (int i = 0; i < ps.next_count; i++) {
            if (uniq > 0 && cmp_node(&ps.next[i], &ps.next[uniq - 1]) == 0) continue;
            ps.next[uniq++] = ps.next[i];
        }
        PtrNode* tmp = ps.nodes;
        ps.nodes = ps.next;
        ps.next = tmp;
        ps.node_count = uniq;
    }

    free(buf);
    free(ps.nodes);
    free(ps.next);

    if (ps.on_flush && ps.out_count > 0 && ps.flush_count > 0) {
        if (ps.on_flush(ps.out, ps.out_count, ps.flush_user)) {
            ps.flush_count++;
            ps.out_count = 0;
        }
    }
    int total = ps.total_out;
    int chunks = ps.flush_count > 0 ? ps.flush_count : (total > 0 ? 1 : 0);
    if (ps.cancelled) {
        set_err(ctx, L"已取消：回溯 %d 层共 %d 条（非系统 %d，系统 %d，分 %d 片）",
                levels_done, total, ps.game_count, ps.sys_count, chunks);
    } else if (total == 0) {
        set_err(ctx, L"回溯 %d 层未找到指向 0x%llX 的模块指针链（可尝试增大偏移、取消4字节对齐或加层数）",
                levels_done, (unsigned long long)target_addr);
    } else if (ps.full) {
        set_err(ctx, L"回溯 %d 层共 %d 条（非系统 %d，系统 %d，分 %d 片；总条数已达上限）",
                levels_done, total, ps.game_count, ps.sys_count, chunks);
    } else if (ps.truncated) {
        set_err(ctx, L"回溯 %d 层共 %d 条（非系统 %d，系统 %d，分 %d 片；中间节点队列已截断）",
                levels_done, total, ps.game_count, ps.sys_count, chunks);
    } else if (ps.sys_count >= ps.sys_cap) {
        set_err(ctx, L"回溯 %d 层共 %d 条（非系统 %d，系统 %d，分 %d 片；系统链已限额）",
                levels_done, total, ps.game_count, ps.sys_count, chunks);
    } else {
        set_err(ctx, L"回溯 %d 层共 %d 条（非系统 %d，系统 %d，分 %d 片）",
                levels_done, total, ps.game_count, ps.sys_count, chunks);
    }
    return ps.flush_count > 0 ? total : ps.out_count;
}

static bool read_ptr_raw(BackendCtx* ctx, uint64_t addr, uint64_t* out);

typedef struct {
    uint64_t key;
    uint64_t val;
    uint8_t  state; /* 0=空 1=有效指针 2=无效/空指针 */
} PtrCacheSlot;

#define PTR_CACHE_CAP 131072u /* 2^17 */

static bool read_ptr_cached(BackendCtx* ctx, PtrCacheSlot* cache, uint64_t addr, uint64_t* out) {
    if (!cache) return read_ptr_raw(ctx, addr, out);
    uint32_t h = (uint32_t)((addr ^ (addr >> 17) ^ (addr >> 31)) * 2654435761u) & (PTR_CACHE_CAP - 1u);
    for (uint32_t step = 0; step < 32u; step++) {
        PtrCacheSlot* s = &cache[(h + step) & (PTR_CACHE_CAP - 1u)];
        if (s->state == 0) {
            uint64_t ptr = 0;
            bool ok = read_ptr_raw(ctx, addr, &ptr) && ptr != 0;
            s->key = addr;
            s->val = ptr;
            s->state = ok ? 1 : 2;
            if (!ok) return false;
            *out = ptr;
            return true;
        }
        if (s->key == addr) {
            if (s->state == 1) { *out = s->val; return true; }
            return false;
        }
    }
    return read_ptr_raw(ctx, addr, out);
}

int backend_pointer_intersect(BackendCtx* ctx, uint64_t new_target_addr,
                              const PointerChain* in_chains, int in_count,
                              PointerChain* out_chains, int max_out) {
    if (!ctx || !backend_is_attached(ctx)) {
        if (ctx) set_err(ctx, L"请先附加目标进程");
        return -1;
    }
    if (!in_chains || in_count <= 0 || !out_chains || max_out <= 0) {
        set_err(ctx, L"没有可校验的候选链");
        return 0;
    }

    PtrCacheSlot* cache = (PtrCacheSlot*)calloc(PTR_CACHE_CAP, sizeof(PtrCacheSlot));
    const ModInfo* last_mod = NULL;
    wchar_t last_mod_name[MT_MAX_MODULE] = {0};

    int kept = 0;
    for (int i = 0; i < in_count && kept < max_out; i++) {
        const PointerChain* c = &in_chains[i];
        if (c->offset_count < 0 || c->offset_count > MT_MAX_OFFSETS) continue;
        const ModInfo* m = (last_mod && _wcsicmp(last_mod_name, c->module_name) == 0)
                           ? last_mod : find_module(ctx, c->module_name);
        if (!m) continue;
        last_mod = m;
        copy_w(last_mod_name, MT_MAX_MODULE, c->module_name);

        uint64_t addr = m->base + c->base_offset;
        bool ok = true;
        for (int j = 0; j < c->offset_count; j++) {
            uint64_t ptr = 0;
            if (!read_ptr_cached(ctx, cache, addr, &ptr)) { ok = false; break; }
            addr = ptr + (uint64_t)(int64_t)c->offsets[j];
        }
        if (ok && addr == new_target_addr) out_chains[kept++] = *c;
    }
    free(cache);
    set_err(ctx, L"交集校验：%d 条候选中保留 %d 条指向 0x%llX 的稳定链",
            in_count, kept, (unsigned long long)new_target_addr);
    return kept;
}

/* ------------------------------------------------------------------ 指针链解析与读写 */

static bool read_ptr_raw(BackendCtx* ctx, uint64_t addr, uint64_t* out) {
    uint8_t buf[8];
    SIZE_T got = 0;
    SIZE_T sz = ctx->is_64bit ? 8 : 4;
    if (!ReadProcessMemory(ctx->hproc, (LPCVOID)(uintptr_t)addr, buf, sz, &got) || got < sz) {
        return false;
    }
    if (sz == 8) {
        uint64_t v;
        memcpy(&v, buf, 8);
        *out = v;
    } else {
        uint32_t v;
        memcpy(&v, buf, 4);
        *out = (uint64_t)v;
    }
    return true;
}

bool backend_resolve_chain(BackendCtx* ctx, const PointerChain* chain, uint64_t* out_addr) {
    if (!ctx || !backend_is_attached(ctx) || !chain || !out_addr) {
        if (ctx) set_err(ctx, L"请先附加目标进程");
        return false;
    }
    if (chain->offset_count < 0 || chain->offset_count > MT_MAX_OFFSETS) {
        set_err(ctx, L"指针链层数非法");
        return false;
    }
    const ModInfo* m = find_module(ctx, chain->module_name);
    if (!m) {
        set_err(ctx, L"未找到模块 %ls（模块列表 %d 个）", chain->module_name, ctx->mod_count);
        return false;
    }
    uint64_t addr = m->base + chain->base_offset;
    for (int i = 0; i < chain->offset_count; i++) {
        uint64_t ptr = 0;
        if (!read_ptr_raw(ctx, addr, &ptr)) {
            set_err(ctx, L"读取指针失败 @ 0x%llX（第 %d 级）",
                    (unsigned long long)addr, i + 1);
            return false;
        }
        if (ptr == 0) {
            set_err(ctx, L"指针为空 @ 0x%llX（第 %d 级）", (unsigned long long)addr, i + 1);
            return false;
        }
        addr = ptr + (uint64_t)(int64_t)chain->offsets[i];
    }
    *out_addr = addr;
    return true;
}

bool backend_read_value(BackendCtx* ctx, uint64_t addr, ValType type, double* out_val) {
    if (!ctx || !backend_is_attached(ctx) || !out_val) {
        if (ctx) set_err(ctx, L"请先附加目标进程");
        return false;
    }
    uint8_t buf[8];
    SIZE_T sz = val_type_size(type);
    SIZE_T got = 0;
    if (!ReadProcessMemory(ctx->hproc, (LPCVOID)(uintptr_t)addr, buf, sz, &got) || got < sz) {
        set_err(ctx, L"读取内存失败 @ 0x%llX", (unsigned long long)addr);
        return false;
    }
    if (!decode_value(buf, type, out_val)) {
        set_err(ctx, L"该地址数值无效（NaN/Inf）");
        return false;
    }
    return true;
}

static bool raw_write(BackendCtx* ctx, uint64_t addr, const void* data, SIZE_T sz, const wchar_t* what) {
    SIZE_T written = 0;
    if (WriteProcessMemory(ctx->hproc, (LPVOID)(uintptr_t)addr, data, sz, &written) && written == sz) {
        return true;
    }
    /* 失败：临时放开该页写保护后重试，并在写入后恢复原保护属性 */
    uint64_t page = addr & ~(uint64_t)0xFFF;
    DWORD oldProt = 0;
    DWORD dummy = 0;
    if (VirtualProtectEx(ctx->hproc, (LPVOID)(uintptr_t)page, 0x1000, PAGE_EXECUTE_READWRITE, &oldProt)) {
        bool ok = (WriteProcessMemory(ctx->hproc, (LPVOID)(uintptr_t)addr, data, sz, &written) && written == sz);
        DWORD lastErr = ok ? 0 : GetLastError();
        VirtualProtectEx(ctx->hproc, (LPVOID)(uintptr_t)page, 0x1000, oldProt, &dummy);
        if (ok) return true;
        set_err(ctx, L"%ls失败 @ 0x%llX（错误码 %lu）", what, (unsigned long long)addr, (unsigned long)lastErr);
        return false;
    }
    set_err(ctx, L"%ls失败 @ 0x%llX（错误码 %lu）", what, (unsigned long long)addr, (unsigned long)GetLastError());
    return false;
}

bool backend_write_value(BackendCtx* ctx, uint64_t addr, ValType type, double new_val) {
    if (!ctx || !backend_is_attached(ctx)) {
        if (ctx) set_err(ctx, L"请先附加目标进程");
        return false;
    }
    if (type == VAL_INT32) {
        int32_t v = (int32_t)new_val;
        return raw_write(ctx, addr, &v, 4, L"写入 int32");
    }
    if (type == VAL_FLOAT) {
        float f = (float)new_val;
        return raw_write(ctx, addr, &f, 4, L"写入 float");
    }
    return raw_write(ctx, addr, &new_val, 8, L"写入 double");
}
