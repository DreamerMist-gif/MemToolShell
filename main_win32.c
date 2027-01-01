/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026-2027 DreamerMist
 * MemToolShell - https://github.com/DreamerMist-gif/MemToolShell
 */
/*
 * 通用指针链与配置管理控制台 (Win32 GUI 模块化外壳 · 零第三方库)
 *
 * 当前通过 build.bat 链接 mem_backend_real.c（或替换为 mem_backend_stub.c 演示）。
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <math.h>
#include <wchar.h>

#include "mem_types.h"
#include "mem_backend.h"
#include "config_store.h"

#define APP_TITLE       L"Pointer Chain Tool Shell (Win32 + C · 模块化框架)"
#define MAIN_CLASS      L"MemToolShellMainWnd"
#define ENTRIES_FILE    L"entries.json"

#define TIMER_FREEZE           1
#define TIMER_LIVE_SCAN        2
#define WM_APP_PTR_PROGRESS    (WM_APP + 1)
#define WM_APP_PTR_DONE        (WM_APP + 2)
#define MAX_WIN_TITLES         1024
#define AUTO_RENDER_CHAIN_MAX  500
#define PTR_CACHE_DIR          L"ptr_cache"
#define PTRC_MAGIC             0x43525450u /* 'PTRC' */
#define PTRC_VERSION           1u
#define PTR_MAX_TOTAL_CHAINS   2000000  /* 旧版写死的总量上限（条）；现仅用于换算默认预留空间，实际由预留空间上限决定 */
#define SPACE_LIMIT_FILE       L"space_limit.txt" /* 预留空间上限持久化文件（MB），保存在 exe 同目录 */
#define SPACE_LIMIT_MIN_MB     1ULL
#define SPACE_LIMIT_MAX_MB     1048576ULL /* 1 TB，仅防误输入 */

enum {
    IDC_LE_PROC_FILTER = 90, IDC_CHK_WINDOWED, IDC_LBL_PROC_COUNT,
    IDC_CB_PROC = 100, IDC_BTN_REFRESH, IDC_BTN_ATTACH, IDC_LBL_ARCH,
    IDC_CB_TYPE, IDC_LE_SCAN_VAL, IDC_BTN_SCAN_FIRST, IDC_BTN_SCAN_NEXT, IDC_BTN_SCAN_RESET,
    IDC_LB_SCAN, IDC_LE_SCAN_WRITE, IDC_BTN_SCAN_WRITE,
    IDC_LE_TARGET_ADDR, IDC_LE_DEPTH, IDC_LE_MAX_OFF, IDC_CHK_ALIGN4,
    IDC_BTN_PTR_SCAN, IDC_BTN_PTR_SAVE, IDC_BTN_PTR_INTERSECT, IDC_BTN_PTR_SHOW_ALL,
    IDC_BTN_PTR_PREV, IDC_LBL_PTR_PAGE, IDC_BTN_PTR_NEXT,
    IDC_LBL_SPACE, IDC_LE_SPACE, IDC_LBL_SPACE_UNIT, IDC_BTN_SPACE_CONFIRM,
    IDC_LB_CHAINS,
    IDC_LE_ENTRY_NAME, IDC_BTN_ADD_ENTRY,
    IDC_LB_ENTRIES,
    IDC_LE_WRITE_VAL, IDC_BTN_WRITE_ONCE, IDC_BTN_FREEZE_TOGGLE,
    IDC_BTN_RENAME_ENTRY, IDC_BTN_DEL_ENTRY, IDC_BTN_SAVE_CFG, IDC_BTN_LOAD_CFG,
    IDC_LBL_STATUS
};

typedef struct {
    uint32_t pid;
    WCHAR title[128];
} WinTitleEntry;

typedef struct {
    int orig_idx;
    const WCHAR* exe_name;
    uint32_t pid;
    const WCHAR* win_title;
} DispProc;

typedef struct App {
    HWND hwnd;
    HFONT font, font_bold;
    HBRUSH bg_brush, white_brush;

    /* 顶部栏：搜索 + 仅窗口程序 + 下拉列表 + 附加 */
    HWND grp_proc, lbl_pfilter, le_proc_filter, chk_windowed, lbl_proc_count;
    HWND cb_proc, btn_refresh, btn_attach, lbl_arch;

    /* 左上：数值扫描 */
    HWND grp_scan, lbl_type, cb_type, lbl_sval, le_scan_val;
    HWND btn_scan_first, btn_scan_next, btn_scan_reset, lb_scan;
    HWND lbl_scan_write, le_scan_write, btn_scan_write;

    /* 左下：指针链回溯与交集校验 */
    HWND grp_ptr, lbl_taddr, le_target_addr, lbl_depth, le_depth, lbl_moff, le_max_off;
    HWND chk_align4, btn_ptr_prev, lbl_ptr_page, btn_ptr_next;
    HWND lbl_space, le_space, lbl_space_unit, btn_space_confirm;
    HWND btn_ptr_scan, btn_ptr_save, btn_ptr_intersect, btn_ptr_show_all, lb_chains;

    /* 右侧：已保存条目与直达修改/锁定 */
    HWND grp_ent, lbl_ename, le_entry_name, btn_add_entry, lb_entries;
    HWND lbl_wval, le_write_val, btn_write_once, btn_freeze_toggle;
    HWND btn_rename_entry, btn_del_entry, btn_save_cfg, btn_load_cfg;

    /* 底部状态栏 */
    HWND lbl_status;

    BOOL layout_busy;

    /* 后端与数据状态 */
    BackendCtx* backend;
    ProcInfo procs[MT_MAX_PROCS];
    int proc_count;
    WinTitleEntry win_titles[MAX_WIN_TITLES];
    int win_title_count;
    int disp_to_orig[MT_MAX_PROCS];
    int disp_count;
    WCHAR attached_exe[MT_MAX_NAME];

    ValueItem scan_results[MT_MAX_MATCHES];
    int scan_result_count;

    PointerChain* chains;
    int chain_count;
    BOOL chains_hidden;
    int chunk_count;       /* ptr_cache 中已落盘分片数量 */
    int cur_page;          /* 当前查看的分片索引 (0-based) */
    int total_chains;      /* 本次扫描/交集总条数 */
    uint64_t space_limit_bytes; /* 预留物理空间上限（字节）：指针链落盘/保存总量按此换算条数截断 */
    BOOL space_truncated;  /* 最近一次回溯/交集是否因预留空间用尽而被截断 */
    WCHAR cache_dir[MAX_PATH];

    /* 后台指针回溯线程状态 */
    HANDLE ptr_thread;
    volatile long ptr_scanning;
    volatile long ptr_cancel;
    uint64_t ptr_req_addr;
    PtrScanConfig ptr_req_cfg;
    int ptr_prog_lvl, ptr_prog_max, ptr_prog_total, ptr_prog_game, ptr_prog_sys, ptr_prog_nodes;
    int ptr_done_n;

    SavedEntry entries[MT_MAX_ENTRIES];
    int entry_count;
} App;

static App* g_app = NULL;
static HINSTANCE g_hinst = NULL;

static void set_status(App* a, const WCHAR* msg) {
    if (a && a->lbl_status) SetWindowTextW(a->lbl_status, msg ? msg : L"");
}

/* 预留物理空间上限（字节）换算为可落盘的指针链条数：
 * ptr_cache 分片与合并后的 .ptr 都按 sizeof(PointerChain) 字节/条 记录，总条数 × 每条字节数 不得超过上限。 */
static uint64_t space_limit_chain_cap(const App* a) {
    uint64_t bytes = (a && a->space_limit_bytes > 0) ? a->space_limit_bytes : 0;
    uint64_t n = bytes / sizeof(PointerChain);
    return (n > 0) ? n : 1;
}

static bool parse_double_w(const WCHAR* s, double* out) {
    if (!s || s[0] == 0) return false;
    WCHAR* end = NULL;
    double v = wcstod(s, &end);
    if (end == s) return false;
    while (*end == L' ' || *end == L'\t' || *end == L'\r' || *end == L'\n') end++;
    if (*end != 0 || !isfinite(v)) return false;
    *out = v;
    return true;
}

static bool parse_u64_hex_w(const WCHAR* s, uint64_t* out) {
    if (!s || s[0] == 0) return false;
    WCHAR* end = NULL;
    unsigned long long v = wcstoull(s, &end, 0);
    if (end == s) return false;
    while (*end == L' ' || *end == L'\t' || *end == L'\r' || *end == L'\n') end++;
    if (*end != 0) return false;
    *out = (uint64_t)v;
    return true;
}

static bool contains_icase(const WCHAR* hay, const WCHAR* needle) {
    if (!needle || needle[0] == 0) return true;
    if (!hay || hay[0] == 0) return false;
    size_t nlen = wcslen(needle);
    for (const WCHAR* p = hay; *p; p++) {
        if (_wcsnicmp(p, needle, nlen) == 0) return true;
    }
    return false;
}

static ValType get_selected_type(App* a) {
    int idx = (int)SendMessageW(a->cb_type, CB_GETCURSEL, 0, 0);
    if (idx == 1) return VAL_FLOAT;
    if (idx == 2) return VAL_DOUBLE;
    return VAL_INT32;
}

static const WCHAR* type_label(ValType t) {
    if (t == VAL_FLOAT) return L"f32";
    if (t == VAL_DOUBLE) return L"f64";
    return L"i32";
}

/* ======================== 进程枚举、窗口标题匹配与筛选 ======================== */
static BOOL CALLBACK enum_win_proc(HWND hwnd, LPARAM lParam) {
    App* a = (App*)lParam;
    if (a->win_title_count >= MAX_WIN_TITLES) return FALSE;
    if (!IsWindowVisible(hwnd)) return TRUE;
    if (GetWindow(hwnd, GW_OWNER) != NULL) return TRUE;
    int tlen = GetWindowTextLengthW(hwnd);
    if (tlen <= 0) return TRUE;

    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0) return TRUE;

    for (int i = 0; i < a->win_title_count; i++) {
        if (a->win_titles[i].pid == pid) return TRUE; /* 每进程保留首个主窗口标题 */
    }

    WinTitleEntry* e = &a->win_titles[a->win_title_count];
    e->pid = pid;
    GetWindowTextW(hwnd, e->title, 128);
    e->title[127] = 0;
    if (e->title[0] != 0) a->win_title_count++;
    return TRUE;
}

static const WCHAR* find_window_title(const App* a, uint32_t pid) {
    for (int i = 0; i < a->win_title_count; i++) {
        if (a->win_titles[i].pid == pid) return a->win_titles[i].title;
    }
    return NULL;
}

static int cmp_disp_proc(const void* pa, const void* pb) {
    const DispProc* a = (const DispProc*)pa;
    const DispProc* b = (const DispProc*)pb;
    int c = _wcsicmp(a->exe_name, b->exe_name);
    if (c != 0) return c;
    if (a->pid < b->pid) return -1;
    if (a->pid > b->pid) return 1;
    return 0;
}

static void populate_proc_combo(App* a) {
    BOOL only_win = (SendMessageW(a->chk_windowed, BM_GETCHECK, 0, 0) == BST_CHECKED);
    WCHAR filter[128] = {0};
    GetWindowTextW(a->le_proc_filter, filter, 128);

    DispProc* list = (DispProc*)malloc((size_t)MT_MAX_PROCS * sizeof(DispProc));
    if (!list) return;
    int n = 0;

    for (int i = 0; i < a->proc_count; i++) {
        const ProcInfo* p = &a->procs[i];
        const WCHAR* wt = find_window_title(a, p->pid);
        if (only_win && !wt) continue;

        if (filter[0] != 0) {
            WCHAR pid_str[32];
            swprintf(pid_str, 32, L"%u", p->pid);
            if (!contains_icase(p->exe_name, filter) &&
                !contains_icase(wt, filter) &&
                !contains_icase(pid_str, filter)) {
                continue;
            }
        }
        list[n].orig_idx = i;
        list[n].exe_name = p->exe_name;
        list[n].pid = p->pid;
        list[n].win_title = wt;
        n++;
    }

    if (n > 1) qsort(list, (size_t)n, sizeof(DispProc), cmp_disp_proc);

    SendMessageW(a->cb_proc, WM_SETREDRAW, FALSE, 0);
    SendMessageW(a->cb_proc, CB_RESETCONTENT, 0, 0);
    a->disp_count = n;
    WCHAR item[320];
    for (int i = 0; i < n; i++) {
        a->disp_to_orig[i] = list[i].orig_idx;
        if (list[i].win_title && list[i].win_title[0]) {
            swprintf(item, 320, L"%ls — %ls (PID %u)",
                     list[i].exe_name, list[i].win_title, list[i].pid);
        } else {
            swprintf(item, 320, L"%ls (PID %u)", list[i].exe_name, list[i].pid);
        }
        SendMessageW(a->cb_proc, CB_ADDSTRING, 0, (LPARAM)item);
    }
    if (n > 0) SendMessageW(a->cb_proc, CB_SETCURSEL, 0, 0);
    SendMessageW(a->cb_proc, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(a->cb_proc, NULL, TRUE);

    free(list);

    WCHAR cnt_txt[64];
    swprintf(cnt_txt, 64, L"显示 %d / %d", n, a->proc_count);
    SetWindowTextW(a->lbl_proc_count, cnt_txt);
}

static void refresh_procs(App* a) {
    a->proc_count = backend_list_processes(a->backend, a->procs, MT_MAX_PROCS);
    a->win_title_count = 0;
    EnumWindows(enum_win_proc, (LPARAM)a);
    populate_proc_combo(a);
    WCHAR msg[128];
    swprintf(msg, 128, L"已刷新进程列表：共 %d 个进程，当前显示 %d 个。", a->proc_count, a->disp_count);
    set_status(a, msg);
}

/* ======================== 列表刷新 ======================== */
static void refresh_scan_listbox(App* a) {
    SendMessageW(a->lb_scan, LB_RESETCONTENT, 0, 0);
    ValType t = get_selected_type(a);
    WCHAR line[128];
    for (int i = 0; i < a->scan_result_count; i++) {
        if (t == VAL_INT32) {
            swprintf(line, 128, L"0x%llX    =    %lld",
                     (unsigned long long)a->scan_results[i].addr,
                     (long long)a->scan_results[i].value);
        } else {
            swprintf(line, 128, L"0x%llX    =    %.4f",
                     (unsigned long long)a->scan_results[i].addr,
                     a->scan_results[i].value);
        }
        SendMessageW(a->lb_scan, LB_ADDSTRING, 0, (LPARAM)line);
    }
}

static WCHAR g_sort_exe[MT_MAX_NAME] = {0};

static int chain_mod_rank(const PointerChain* c) {
    if (g_sort_exe[0] && _wcsicmp(c->module_name, g_sort_exe) == 0) return 0;
    if (_wcsnicmp(c->module_name, L"System", 6) == 0 ||
        _wcsnicmp(c->module_name, L"mscorlib", 8) == 0 ||
        _wcsnicmp(c->module_name, L"Windows", 7) == 0 ||
        _wcsnicmp(c->module_name, L"Microsoft", 9) == 0) {
        return 2;
    }
    return 1;
}

static int chain_is_aligned4(const PointerChain* c) {
    for (int i = 0; i < c->offset_count; i++) {
        if ((c->offsets[i] & 3) != 0) return 0;
    }
    return 1;
}

static uint64_t chain_off_sum(const PointerChain* c) {
    uint64_t s = 0;
    for (int i = 0; i < c->offset_count; i++) {
        int32_t v = c->offsets[i];
        s += (uint64_t)(v < 0 ? -v : v);
    }
    return s;
}

static int cmp_chain_quality(const void* pa, const void* pb) {
    const PointerChain* a = (const PointerChain*)pa;
    const PointerChain* b = (const PointerChain*)pb;
    int ra = chain_mod_rank(a), rb = chain_mod_rank(b);
    if (ra != rb) return ra - rb;
    int aa = chain_is_aligned4(a), ab = chain_is_aligned4(b);
    if (aa != ab) return ab - aa;
    if (a->offset_count != b->offset_count) return a->offset_count - b->offset_count;
    uint64_t sa = chain_off_sum(a), sb = chain_off_sum(b);
    if (sa < sb) return -1;
    if (sa > sb) return 1;
    return 0;
}

static void sort_chains_by_quality(App* a) {
    if (!a || !a->chains || a->chain_count <= 1) return;
    wcsncpy(g_sort_exe, a->attached_exe, MT_MAX_NAME - 1);
    g_sort_exe[MT_MAX_NAME - 1] = 0;
    qsort(a->chains, (size_t)a->chain_count, sizeof(PointerChain), cmp_chain_quality);
}

static void refresh_chain_listbox(App* a, BOOL force_show_all) {
    SendMessageW(a->lb_chains, WM_SETREDRAW, FALSE, 0);
    SendMessageW(a->lb_chains, LB_RESETCONTENT, 0, 0);
    if (!force_show_all && a->chain_count > AUTO_RENDER_CHAIN_MAX) {
        a->chains_hidden = TRUE;
        WCHAR hint[256];
        swprintf(hint, 256,
                 L"[共 %d 条候选链，超过 %d 条已默认隐藏以免卡顿] 请先「保存 .ptr」做交集，或点「列出全部」。",
                 a->chain_count, AUTO_RENDER_CHAIN_MAX);
        SendMessageW(a->lb_chains, LB_ADDSTRING, 0, (LPARAM)hint);
    } else {
        a->chains_hidden = FALSE;
        if (a->chain_count > 0) {
            SendMessageW(a->lb_chains, LB_INITSTORAGE, (WPARAM)a->chain_count, (LPARAM)(a->chain_count * 64));
        }
        WCHAR line[512];
        for (int i = 0; i < a->chain_count; i++) {
            chain_format_w(&a->chains[i], line, 512);
            SendMessageW(a->lb_chains, LB_ADDSTRING, 0, (LPARAM)line);
        }
    }
    SendMessageW(a->lb_chains, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(a->lb_chains, NULL, TRUE);
}

static void refresh_entries_listbox(App* a) {
    int prev = (int)SendMessageW(a->lb_entries, LB_GETCURSEL, 0, 0);
    SendMessageW(a->lb_entries, LB_RESETCONTENT, 0, 0);
    WCHAR cstr[256], line[640];
    for (int i = 0; i < a->entry_count; i++) {
        const SavedEntry* e = &a->entries[i];
        chain_format_w(&e->chain, cstr, 256);
        swprintf(line, 640, L"%ls %ls [%ls] 当前: %.2f | 目标: %.2f | %ls",
                 e->freeze_enabled ? L"[锁]" : L"[  ]",
                 e->name, type_label(e->type),
                 e->last_value, e->freeze_value, cstr);
        SendMessageW(a->lb_entries, LB_ADDSTRING, 0, (LPARAM)line);
    }
    if (prev >= 0 && prev < a->entry_count) {
        SendMessageW(a->lb_entries, LB_SETCURSEL, (WPARAM)prev, 0);
    }
}

static BOOL choose_ptr_file(App* a, BOOL save, WCHAR* path, DWORD cap) {
    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    path[0] = 0;
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = a->hwnd;
    ofn.lpstrFilter = L"指针链文件 (*.ptr)\0*.ptr\0所有文件 (*.*)\0*.*\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = cap;
    ofn.lpstrDefExt = L"ptr";
    ofn.Flags = save ? (OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST) : (OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST);
    return save ? GetSaveFileNameW(&ofn) : GetOpenFileNameW(&ofn);
}

/* ======================== 业务事件 ======================== */
static void on_attach_toggle(App* a) {
    if (backend_is_attached(a->backend)) {
        backend_detach(a->backend);
        a->attached_exe[0] = 0;
        SetWindowTextW(a->btn_attach, L"附加进程");
        SetWindowTextW(a->lbl_arch, L"未附加");
        InvalidateRect(a->btn_attach, NULL, FALSE);
        set_status(a, backend_last_error(a->backend));
        return;
    }

    int didx = (int)SendMessageW(a->cb_proc, CB_GETCURSEL, 0, 0);
    if (didx < 0 || didx >= a->disp_count) {
        set_status(a, L"请先选择一个目标进程。");
        return;
    }
    const ProcInfo* target = &a->procs[a->disp_to_orig[didx]];
    bool is64 = false;
    if (!backend_attach(a->backend, target->pid, target->exe_name, &is64)) {
        set_status(a, backend_last_error(a->backend));
        return;
    }
    wcsncpy(a->attached_exe, target->exe_name, MT_MAX_NAME - 1);
    a->attached_exe[MT_MAX_NAME - 1] = 0;
    SetWindowTextW(a->btn_attach, L"断开附加");
    SetWindowTextW(a->lbl_arch, is64 ? L"位宽: 64-bit" : L"位宽: 32-bit");
    InvalidateRect(a->btn_attach, NULL, FALSE);
    set_status(a, backend_last_error(a->backend));
}

static void on_scan_first(App* a) {
    WCHAR buf[128];
    double val = 0.0;
    GetWindowTextW(a->le_scan_val, buf, 128);
    if (!parse_double_w(buf, &val)) {
        set_status(a, L"请输入有效的扫描数值。");
        return;
    }
    int n = backend_scan_first(a->backend, get_selected_type(a), val, a->scan_results, MT_MAX_MATCHES);
    if (n < 0) {
        set_status(a, backend_last_error(a->backend));
        return;
    }
    a->scan_result_count = (n > MT_MAX_MATCHES) ? MT_MAX_MATCHES : n;
    refresh_scan_listbox(a);
    WCHAR msg[128];
    swprintf(msg, 128, L"首次扫描命中 %d 条（列表最多显示 %d 条）。", n, a->scan_result_count);
    set_status(a, msg);
}

static void on_scan_next(App* a) {
    WCHAR buf[128];
    double val = 0.0;
    GetWindowTextW(a->le_scan_val, buf, 128);
    if (!parse_double_w(buf, &val)) {
        set_status(a, L"请输入有效的过滤数值。");
        return;
    }
    int n = backend_scan_next(a->backend, get_selected_type(a), val, a->scan_results, MT_MAX_MATCHES);
    if (n < 0) {
        set_status(a, backend_last_error(a->backend));
        return;
    }
    a->scan_result_count = (n > MT_MAX_MATCHES) ? MT_MAX_MATCHES : n;
    refresh_scan_listbox(a);
    WCHAR msg[128];
    swprintf(msg, 128, L"二次过滤剩余 %d 条。", n);
    set_status(a, msg);
}

static void on_scan_reset(App* a) {
    backend_scan_reset(a->backend);
    a->scan_result_count = 0;
    refresh_scan_listbox(a);
    set_status(a, L"已清空扫描结果。");
}

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t count;
} PtrcHeader;

static void ensure_cache_dir(App* a) {
    if (a->cache_dir[0]) return;
    WCHAR exe_dir[MAX_PATH] = {0};
    DWORD n = GetModuleFileNameW(NULL, exe_dir, MAX_PATH);
    if (n > 0) {
        WCHAR* sl = wcsrchr(exe_dir, L'\\');
        if (sl) *sl = 0;
    }
    if (exe_dir[0]) {
        swprintf(a->cache_dir, MAX_PATH, L"%ls\\%ls", exe_dir, PTR_CACHE_DIR);
    } else {
        wcscpy(a->cache_dir, PTR_CACHE_DIR);
    }
    CreateDirectoryW(a->cache_dir, NULL);
}

static void ptrc_chunk_path(const App* a, int idx, WCHAR* out, int cap) {
    swprintf(out, cap, L"%ls\\chunk_%04d.ptrc", a->cache_dir, idx);
}

static void ptrc_clear_dir(App* a) {
    ensure_cache_dir(a);
    WCHAR pat[MAX_PATH];
    swprintf(pat, MAX_PATH, L"%ls\\chunk_*.ptrc", a->cache_dir);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            WCHAR full[MAX_PATH];
            swprintf(full, MAX_PATH, L"%ls\\%ls", a->cache_dir, fd.cFileName);
            DeleteFileW(full);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    a->chunk_count = 0;
    a->cur_page = 0;
    a->total_chains = 0;
}

static bool ptrc_write_file(const WCHAR* path, const PointerChain* chains, int count) {
    FILE* f = _wfopen(path, L"wb");
    if (!f) return false;
    PtrcHeader hdr = { PTRC_MAGIC, PTRC_VERSION, (uint32_t)count };
    bool ok = (fwrite(&hdr, sizeof(hdr), 1, f) == 1);
    if (ok && count > 0) {
        ok = (fwrite(chains, sizeof(PointerChain), (size_t)count, f) == (size_t)count);
    }
    fclose(f);
    return ok;
}

static int ptrc_read_file(const WCHAR* path, PointerChain* out, int max_out) {
    FILE* f = _wfopen(path, L"rb");
    if (!f) return -1;
    PtrcHeader hdr = {0};
    if (fread(&hdr, sizeof(hdr), 1, f) != 1 || hdr.magic != PTRC_MAGIC || hdr.version != PTRC_VERSION) {
        fclose(f);
        return -1;
    }
    int want = (int)hdr.count;
    if (want > max_out) want = max_out;
    int got = (want > 0) ? (int)fread(out, sizeof(PointerChain), (size_t)want, f) : 0;
    fclose(f);
    return got;
}

static bool ptr_chunk_flush_cb(const PointerChain* chains, int count, void* user) {
    App* a = (App*)user;
    if (!a || count <= 0) return true;
    /* 按预留物理空间上限截断：写入总数不得超过 上限字节 / sizeof(PointerChain) */
    uint64_t cap = space_limit_chain_cap(a);
    uint64_t used = (uint64_t)a->total_chains;
    if (used >= cap) { a->space_truncated = TRUE; return false; }
    int allow = count;
    if (used + (uint64_t)count > cap) {
        allow = (int)(cap - used);
        a->space_truncated = TRUE;
    }
    ensure_cache_dir(a);
    WCHAR path[MAX_PATH];
    ptrc_chunk_path(a, a->chunk_count, path, MAX_PATH);
    if (!ptrc_write_file(path, chains, allow)) return false;
    a->chunk_count++;
    a->total_chains += allow;
    return allow == count; /* 返回 false 通知后端已达预留空间上限，停止继续回溯输出 */
}

static void update_page_label(App* a) {
    int pages = (a->chunk_count > 0) ? a->chunk_count : (a->chain_count > 0 ? 1 : 0);
    WCHAR txt[64];
    if (pages <= 0) {
        wcscpy(txt, L"第 0 / 0 页");
    } else {
        swprintf(txt, 64, L"第 %d / %d 页", a->cur_page + 1, pages);
    }
    if (a->lbl_ptr_page) SetWindowTextW(a->lbl_ptr_page, txt);
}

static void load_page_chunk(App* a, int page_idx, BOOL force_show_all) {
    int pages = (a->chunk_count > 0) ? a->chunk_count : (a->chain_count > 0 ? 1 : 0);
    if (pages <= 0) {
        a->cur_page = 0;
        a->chain_count = 0;
        refresh_chain_listbox(a, FALSE);
        update_page_label(a);
        return;
    }
    if (page_idx < 0) page_idx = 0;
    if (page_idx >= pages) page_idx = pages - 1;
    a->cur_page = page_idx;
    if (a->chunk_count > 0) {
        WCHAR path[MAX_PATH];
        ptrc_chunk_path(a, page_idx, path, MAX_PATH);
        int got = ptrc_read_file(path, a->chains, MT_MAX_CHAINS);
        if (got < 0) got = 0;
        a->chain_count = got;
        sort_chains_by_quality(a);
    }
    refresh_chain_listbox(a, force_show_all);
    update_page_label(a);
}

static void on_ptr_page(App* a, int delta) {
    int pages = (a->chunk_count > 0) ? a->chunk_count : (a->chain_count > 0 ? 1 : 0);
    if (pages <= 1) return;
    int next = a->cur_page + delta;
    if (next < 0) next = 0;
    if (next >= pages) next = pages - 1;
    if (next == a->cur_page) return;
    load_page_chunk(a, next, FALSE);
    WCHAR msg[160];
    swprintf(msg, 160, L"已切换到第 %d / %d 页（本页 %d 条，总计 %d 条）。",
             a->cur_page + 1, pages, a->chain_count, a->total_chains);
    set_status(a, msg);
}

static bool ptrc_merge_to_file(App* a, const WCHAR* dest_path) {
    FILE* out = _wfopen(dest_path, L"wb");
    if (!out) return false;
    PtrcHeader hdr = { PTRC_MAGIC, PTRC_VERSION, 0 };
    if (fwrite(&hdr, sizeof(hdr), 1, out) != 1) {
        fclose(out);
        return false;
    }
    PointerChain* buf = (PointerChain*)malloc((size_t)MT_MAX_CHAINS * sizeof(PointerChain));
    if (!buf) {
        fclose(out);
        return false;
    }
    uint32_t total = 0;
    bool ok = true;
    for (int i = 0; i < a->chunk_count; i++) {
        WCHAR cpath[MAX_PATH];
        ptrc_chunk_path(a, i, cpath, MAX_PATH);
        int got = ptrc_read_file(cpath, buf, MT_MAX_CHAINS);
        if (got < 0) { ok = false; break; }
        if (got > 0) {
            if (fwrite(buf, sizeof(PointerChain), (size_t)got, out) != (size_t)got) {
                ok = false; break;
            }
            total += (uint32_t)got;
        }
    }
    free(buf);
    if (ok) {
        hdr.count = total;
        fseek(out, 0, SEEK_SET);
        ok = (fwrite(&hdr, sizeof(hdr), 1, out) == 1);
    }
    fclose(out);
    if (!ok) DeleteFileW(dest_path);
    return ok;
}

static void ptr_progress_cb(int cur_lvl, int max_lvl, int total_found,
                            int non_sys, int sys, int node_count, void* user) {
    App* a = (App*)user;
    if (!a || !a->hwnd) return;
    a->ptr_prog_lvl = cur_lvl;
    a->ptr_prog_max = max_lvl;
    a->ptr_prog_total = total_found;
    a->ptr_prog_game = non_sys;
    a->ptr_prog_sys = sys;
    a->ptr_prog_nodes = node_count;
    PostMessageW(a->hwnd, WM_APP_PTR_PROGRESS, 0, 0);
}

static void set_ptr_controls_enabled(App* a, BOOL enabled) {
    EnableWindow(a->btn_ptr_save, enabled);
    EnableWindow(a->btn_ptr_intersect, enabled);
    EnableWindow(a->btn_ptr_prev, enabled);
    EnableWindow(a->btn_ptr_next, enabled);
    EnableWindow(a->btn_ptr_show_all, enabled);
    EnableWindow(a->btn_attach, enabled);
    EnableWindow(a->chk_align4, enabled);
    EnableWindow(a->le_space, enabled);
    EnableWindow(a->btn_space_confirm, enabled);
    SetWindowTextW(a->btn_ptr_scan, enabled ? L"自动指针回溯" : L"取消回溯");
}

static DWORD WINAPI ptr_scan_worker(LPVOID param) {
    App* a = (App*)param;
    a->ptr_done_n = backend_pointer_scan(a->backend, a->ptr_req_addr, &a->ptr_req_cfg,
                                         a->chains, MT_MAX_CHAINS);
    PostMessageW(a->hwnd, WM_APP_PTR_DONE, 0, 0);
    return 0;
}

static void on_ptr_scan(App* a) {
    if (a->ptr_scanning) {
        InterlockedExchange(&a->ptr_cancel, 1);
        set_status(a, L"正在取消回溯，请稍候…");
        return;
    }
    WCHAR buf[128];
    uint64_t addr = 0;
    GetWindowTextW(a->le_target_addr, buf, 128);
    if (!parse_u64_hex_w(buf, &addr) || addr == 0) {
        set_status(a, L"请填入有效的目标地址（如 0x20001040，或双击上方扫描结果）。");
        return;
    }
    ptrc_clear_dir(a);
    a->space_truncated = FALSE;
    ZeroMemory(&a->ptr_req_cfg, sizeof(a->ptr_req_cfg));
    a->ptr_req_cfg.max_depth = 4;
    a->ptr_req_cfg.max_offset = 0x800;
    a->ptr_req_cfg.max_results = MT_MAX_CHAINS;
    a->ptr_req_cfg.align4_only = (SendMessageW(a->chk_align4, BM_GETCHECK, 0, 0) == BST_CHECKED);
    a->ptr_req_cfg.on_flush = ptr_chunk_flush_cb;
    a->ptr_req_cfg.flush_user = a;
    /* 总量上限不再按链数量写死，而是由「预留空间上限(MB) ÷ sizeof(PointerChain)」换算得出 */
    uint64_t cap = space_limit_chain_cap(a);
    a->ptr_req_cfg.max_total_results = (cap > (uint64_t)INT32_MAX) ? INT32_MAX : (int)cap;
    a->ptr_req_cfg.on_progress = ptr_progress_cb;
    a->ptr_req_cfg.progress_user = a;
    a->ptr_req_cfg.cancel_flag = &a->ptr_cancel;

    GetWindowTextW(a->le_depth, buf, 128);
    int d = _wtoi(buf);
    if (d >= 1 && d <= MT_MAX_OFFSETS) a->ptr_req_cfg.max_depth = d;
    GetWindowTextW(a->le_max_off, buf, 128);
    uint64_t mo = 0;
    if (parse_u64_hex_w(buf, &mo) && mo <= 0x100000) a->ptr_req_cfg.max_offset = (uint32_t)mo;

    a->ptr_req_addr = addr;
    InterlockedExchange(&a->ptr_cancel, 0);
    InterlockedExchange(&a->ptr_scanning, 1);
    set_ptr_controls_enabled(a, FALSE);
    set_status(a, L"正在后台回溯指针链…（可随时点击「取消回溯」）");

    a->ptr_thread = CreateThread(NULL, 0, ptr_scan_worker, a, 0, NULL);
    if (!a->ptr_thread) {
        InterlockedExchange(&a->ptr_scanning, 0);
        set_ptr_controls_enabled(a, TRUE);
        set_status(a, L"创建后台回溯线程失败。");
    }
}

static void on_ptr_scan_done(App* a) {
    if (a->ptr_thread) {
        WaitForSingleObject(a->ptr_thread, INFINITE);
        CloseHandle(a->ptr_thread);
        a->ptr_thread = NULL;
    }
    InterlockedExchange(&a->ptr_scanning, 0);
    set_ptr_controls_enabled(a, TRUE);

    int n = a->ptr_done_n;
    if (n < 0) {
        set_status(a, backend_last_error(a->backend));
        return;
    }
    if (a->chunk_count > 0) {
        load_page_chunk(a, 0, FALSE);
    } else {
        a->chain_count = n;
        a->total_chains = n;
        a->cur_page = 0;
        sort_chains_by_quality(a);
        refresh_chain_listbox(a, FALSE);
        update_page_label(a);
    }
    WCHAR msg[512];
    int stored = a->total_chains > 0 ? a->total_chains : a->chain_count;
    BOOL hit_cap = (a->space_truncated || (uint64_t)stored >= space_limit_chain_cap(a));
    swprintf(msg, 512, L"%ls%ls%ls", backend_last_error(a->backend),
             a->chunk_count > 0 ? L"（已分片暂存 ptr_cache/，可翻页查看或打包保存）" : L"",
             hit_cap ? L"；已达预留空间上限，后续指针链已截断。" : L"");
    set_status(a, msg);
}

static void on_ptr_save(App* a) {
    if (a->chunk_count <= 0 && a->chain_count <= 0) {
        set_status(a, L"当前没有可保存的候选指针链。");
        return;
    }
    WCHAR path[MAX_PATH];
    if (!choose_ptr_file(a, TRUE, path, MAX_PATH)) return;
    bool ok = false;
    if (a->chunk_count > 1) {
        ok = ptrc_merge_to_file(a, path);
    } else {
        ok = ptr_file_save(path, a->chains, a->chain_count);
    }
    if (ok) {
        WCHAR msg[200];
        swprintf(msg, 200, L"已合并打包保存共 %d 条候选指针链到所选 .ptr 文件。",
                 a->total_chains > 0 ? a->total_chains : a->chain_count);
        set_status(a, msg);
    } else {
        set_status(a, L"保存 .ptr 文件失败。");
    }
}

static void on_ptr_intersect(App* a) {
    WCHAR buf[128];
    uint64_t new_addr = 0;
    GetWindowTextW(a->le_target_addr, buf, 128);
    if (!parse_u64_hex_w(buf, &new_addr) || new_addr == 0) {
        set_status(a, L"请先填入重启后的新目标地址。");
        return;
    }
    WCHAR path[MAX_PATH];
    if (!choose_ptr_file(a, FALSE, path, MAX_PATH)) return;

    PointerChain* loaded = (PointerChain*)malloc((size_t)MT_MAX_CHAINS * sizeof(PointerChain));
    PointerChain* kept_buf = (PointerChain*)malloc((size_t)MT_MAX_CHAINS * sizeof(PointerChain));
    if (!loaded || !kept_buf) {
        free(loaded); free(kept_buf);
        set_status(a, L"内存不足。");
        return;
    }

    FILE* f = _wfopen(path, L"rb");
    if (!f) {
        free(loaded); free(kept_buf);
        set_status(a, L"打开 .ptr 文件失败。");
        return;
    }
    PtrcHeader hdr = {0};
    bool is_binary = (fread(&hdr, sizeof(hdr), 1, f) == 1 && hdr.magic == PTRC_MAGIC && hdr.version == PTRC_VERSION);

    ptrc_clear_dir(a);
    a->space_truncated = FALSE;
    int total_in = 0, kept_fill = 0;
    int err = 0;

    if (is_binary) {
        uint32_t remain = hdr.count;
        while (remain > 0 && !a->space_truncated) {
            int batch = (remain > (uint32_t)MT_MAX_CHAINS) ? MT_MAX_CHAINS : (int)remain;
            int got = (int)fread(loaded, sizeof(PointerChain), (size_t)batch, f);
            if (got <= 0) break;
            remain -= (uint32_t)got;
            total_in += got;
            int k = backend_pointer_intersect(a->backend, new_addr, loaded, got,
                                              kept_buf + kept_fill, MT_MAX_CHAINS - kept_fill);
            if (k < 0) { err = 1; break; }
            kept_fill += k;
            if (kept_fill >= MT_MAX_CHAINS) {
                if (!ptr_chunk_flush_cb(kept_buf, kept_fill, a)) {
                    kept_fill = 0;
                    if (a->space_truncated) break; /* 预留空间用尽：正常截断结束 */
                    err = 1; break;
                }
                kept_fill = 0;
            }
        }
        fclose(f);
    } else {
        fclose(f);
        int lc = ptr_file_load(path, loaded, MT_MAX_CHAINS);
        if (lc <= 0) {
            free(loaded); free(kept_buf);
            set_status(a, L"读取 .ptr 文件失败或文件为空。");
            return;
        }
        total_in = lc;
        int k = backend_pointer_intersect(a->backend, new_addr, loaded, lc, kept_buf, MT_MAX_CHAINS);
        if (k < 0) err = 1;
        else kept_fill = k;
    }
    free(loaded);

    if (err) {
        free(kept_buf);
        set_status(a, backend_last_error(a->backend));
        return;
    }

    if (a->chunk_count > 0) {
        if (kept_fill > 0) ptr_chunk_flush_cb(kept_buf, kept_fill, a);
        free(kept_buf);
        load_page_chunk(a, 0, FALSE);
    } else {
        /* 未分片（单页内存结果）时同样按预留空间上限截断 */
        uint64_t cap = space_limit_chain_cap(a);
        if ((uint64_t)kept_fill > cap) {
            kept_fill = (int)cap;
            a->space_truncated = TRUE;
        }
        if (kept_fill > 0) memcpy(a->chains, kept_buf, (size_t)kept_fill * sizeof(PointerChain));
        free(kept_buf);
        a->chain_count = kept_fill;
        a->total_chains = kept_fill;
        a->cur_page = 0;
        sort_chains_by_quality(a);
        refresh_chain_listbox(a, FALSE);
        update_page_label(a);
    }

    int stored = (a->chunk_count > 0) ? a->total_chains : kept_fill;
    WCHAR msg[512];
    swprintf(msg, 512, L"交集校验完成：%d -> %d 条稳定链（共 %d 页）%ls%ls",
             total_in, stored, a->chunk_count > 0 ? a->chunk_count : (stored > 0 ? 1 : 0),
             a->chains_hidden ? L"；当前页已默认隐藏，可点「列出全部」。" : L"。",
             a->space_truncated ? L"已达预留空间上限，后续稳定链已截断。" : L"");
    set_status(a, msg);
}

static bool auto_save_cfg(App* a);

static void on_add_entry(App* a) {
    if (a->entry_count >= MT_MAX_ENTRIES) {
        set_status(a, L"已达到条目上限。");
        return;
    }
    if (a->chains_hidden) {
        set_status(a, L"当前列表已隐藏，请先点击「列出全部」或继续做交集筛选。");
        return;
    }
    int cidx = (int)SendMessageW(a->lb_chains, LB_GETCURSEL, 0, 0);
    if (cidx < 0 || cidx >= a->chain_count) {
        set_status(a, L"请先在左侧候选指针链列表中选中一条。");
        return;
    }
    WCHAR name[MT_MAX_NAME];
    GetWindowTextW(a->le_entry_name, name, MT_MAX_NAME);
    if (name[0] == 0) {
        swprintf(name, MT_MAX_NAME, L"数值_%d", a->entry_count + 1);
    }
    SavedEntry* e = &a->entries[a->entry_count++];
    ZeroMemory(e, sizeof(*e));
    wcsncpy(e->name, name, MT_MAX_NAME - 1);
    wcsncpy(e->exe_name, a->attached_exe[0] ? a->attached_exe : L"target.exe", MT_MAX_NAME - 1);
    e->type = get_selected_type(a);
    e->chain = a->chains[cidx];
    e->freeze_value = 0.0;
    e->freeze_enabled = false;
    refresh_entries_listbox(a);
    bool saved = auto_save_cfg(a);
    set_status(a, saved ? L"已添加到右侧列表并自动保存到 entries.json。" : L"已添加条目，但自动保存失败。");
}

static void on_write_once(App* a) {
    int idx = (int)SendMessageW(a->lb_entries, LB_GETCURSEL, 0, 0);
    if (idx < 0 || idx >= a->entry_count) {
        set_status(a, L"请先选中一条已保存条目。");
        return;
    }
    WCHAR buf[128];
    double val = 0.0;
    GetWindowTextW(a->le_write_val, buf, 128);
    if (!parse_double_w(buf, &val)) {
        set_status(a, L"请输入有效的目标写入值。");
        return;
    }
    SavedEntry* e = &a->entries[idx];
    e->freeze_value = val;
    uint64_t addr = 0;
    if (!backend_resolve_chain(a->backend, &e->chain, &addr)) {
        set_status(a, L"解析指针链失败（请确认已附加目标）。");
        return;
    }
    e->last_resolved_addr = addr;
    if (backend_write_value(a->backend, addr, e->type, val)) {
        e->last_value = val;
        refresh_entries_listbox(a);
        auto_save_cfg(a);
        set_status(a, L"已写入目标值并自动保存配置。");
    } else {
        set_status(a, L"写入失败。");
    }
}

static void on_freeze_toggle(App* a) {
    int idx = (int)SendMessageW(a->lb_entries, LB_GETCURSEL, 0, 0);
    if (idx < 0 || idx >= a->entry_count) {
        set_status(a, L"请先选中一条已保存条目。");
        return;
    }
    SavedEntry* e = &a->entries[idx];
    WCHAR buf[128];
    GetWindowTextW(a->le_write_val, buf, 128);
    double val = 0.0;
    if (!e->freeze_enabled && parse_double_w(buf, &val)) {
        e->freeze_value = val;
    }
    e->freeze_enabled = !e->freeze_enabled;
    refresh_entries_listbox(a);
    auto_save_cfg(a);
    set_status(a, e->freeze_enabled ? L"已开启定时锁定并自动保存。" : L"已解除锁定并自动保存。");
}

static void on_rename_entry(App* a) {
    int idx = (int)SendMessageW(a->lb_entries, LB_GETCURSEL, 0, 0);
    if (idx < 0 || idx >= a->entry_count) {
        set_status(a, L"请先在右侧列表中选中要重命名的条目。");
        return;
    }
    WCHAR name[MT_MAX_NAME];
    GetWindowTextW(a->le_entry_name, name, MT_MAX_NAME);
    if (name[0] == 0) {
        set_status(a, L"请先在上方「名称:」输入框填入新名称。");
        return;
    }
    wcsncpy(a->entries[idx].name, name, MT_MAX_NAME - 1);
    a->entries[idx].name[MT_MAX_NAME - 1] = 0;
    refresh_entries_listbox(a);
    SendMessageW(a->lb_entries, LB_SETCURSEL, (WPARAM)idx, 0);
    WCHAR msg[200];
    bool saved = auto_save_cfg(a);
    swprintf(msg, 200, saved ? L"已重命名为「%ls」并自动保存到 entries.json。" : L"已重命名为「%ls」（自动保存失败）。", a->entries[idx].name);
    set_status(a, msg);
}

static void on_del_entry(App* a) {
    int idx = (int)SendMessageW(a->lb_entries, LB_GETCURSEL, 0, 0);
    if (idx < 0 || idx >= a->entry_count) return;
    for (int i = idx; i < a->entry_count - 1; i++) a->entries[i] = a->entries[i + 1];
    a->entry_count--;
    refresh_entries_listbox(a);
    bool saved = auto_save_cfg(a);
    set_status(a, saved ? L"已删除条目并自动保存到 entries.json。" : L"已删除条目（自动保存失败）。");
}

static void get_exe_rel_path(const WCHAR* filename, WCHAR* out, int cap) {
    WCHAR exe_dir[MAX_PATH] = {0};
    DWORD n = GetModuleFileNameW(NULL, exe_dir, MAX_PATH);
    if (n > 0) {
        WCHAR* sl = wcsrchr(exe_dir, L'\\');
        if (sl) *sl = 0;
    }
    if (exe_dir[0]) {
        swprintf(out, cap, L"%ls\\%ls", exe_dir, filename);
    } else {
        wcsncpy(out, filename, cap - 1);
        out[cap - 1] = 0;
    }
}

static bool auto_save_cfg(App* a) {
    if (!a) return false;
    WCHAR path[MAX_PATH];
    get_exe_rel_path(ENTRIES_FILE, path, MAX_PATH);
    return entries_file_save(path, a->entries, a->entry_count);
}

/* ======================== 预留物理空间上限（以磁盘空间限制指针链总量） ======================== */
/* 旧版在代码里写死 2,000,000 条总量上限：按每条指针链落盘记录 sizeof(PointerChain) 字节计约 580 MB。
 * 这里向上取整到 1 GB（1024 MB）作为输入框默认值，用户可手动调整并通过「确认」生效。 */
static uint64_t space_limit_default_mb(void) {
    const uint64_t gb = 1024ULL * 1024ULL * 1024ULL;
    uint64_t old_bytes = (uint64_t)PTR_MAX_TOTAL_CHAINS * sizeof(PointerChain);
    uint64_t n_gb = (old_bytes + gb - 1) / gb;
    if (n_gb < 1) n_gb = 1;
    return n_gb * 1024ULL;
}

static void space_limit_load(App* a) {
    a->space_limit_bytes = space_limit_default_mb() * 1024ULL * 1024ULL;
    WCHAR path[MAX_PATH];
    get_exe_rel_path(SPACE_LIMIT_FILE, path, MAX_PATH);
    FILE* f = _wfopen(path, L"rb");
    if (!f) return;
    char line[64] = {0};
    if (fgets(line, sizeof(line), f)) {
        unsigned long long mb = strtoull(line, NULL, 10);
        if (mb >= SPACE_LIMIT_MIN_MB && mb <= SPACE_LIMIT_MAX_MB) {
            a->space_limit_bytes = (uint64_t)mb * 1024ULL * 1024ULL;
        }
    }
    fclose(f);
}

static bool space_limit_save(uint64_t mb) {
    WCHAR path[MAX_PATH];
    get_exe_rel_path(SPACE_LIMIT_FILE, path, MAX_PATH);
    FILE* f = _wfopen(path, L"wb");
    if (!f) return false;
    fprintf(f, "%llu\n", (unsigned long long)mb);
    fclose(f);
    return true;
}

static void on_space_confirm(App* a) {
    WCHAR buf[64] = {0};
    GetWindowTextW(a->le_space, buf, 64);
    WCHAR* end = NULL;
    unsigned long long mb = wcstoull(buf, &end, 10);
    while (end && (*end == L' ' || *end == L'\t' || *end == L'\r' || *end == L'\n')) end++;
    if (end == buf || !end || *end != 0 || mb < SPACE_LIMIT_MIN_MB || mb > SPACE_LIMIT_MAX_MB) {
        WCHAR msg[256];
        swprintf(msg, 256, L"请输入有效的预留空间上限（%llu ~ %llu MB 的整数）。\n当前输入：%ls",
                 (unsigned long long)SPACE_LIMIT_MIN_MB, (unsigned long long)SPACE_LIMIT_MAX_MB,
                 buf[0] ? buf : L"（空）");
        MessageBoxW(a->hwnd, msg, L"预留物理空间上限", MB_OK | MB_ICONWARNING);
        return;
    }
    ensure_cache_dir(a);
    ULARGE_INTEGER avail;
    avail.QuadPart = 0;
    BOOL has_free = GetDiskFreeSpaceExW(a->cache_dir, &avail, NULL, NULL);
    uint64_t free_bytes = has_free ? (uint64_t)avail.QuadPart : 0;
    uint64_t req_bytes = (uint64_t)mb * 1024ULL * 1024ULL;
    if (has_free && req_bytes > free_bytes) {
        WCHAR msg[320];
        swprintf(msg, 320,
                 L"设置失败：预留空间 %llu MB 超过了所在磁盘的剩余空间（约 %llu MB）。\n请改小数值后再确认。",
                 mb, (unsigned long long)(free_bytes / (1024ULL * 1024ULL)));
        MessageBoxW(a->hwnd, msg, L"预留物理空间上限", MB_OK | MB_ICONERROR);
        return;
    }

    a->space_limit_bytes = req_bytes;
    space_limit_save(mb);
    uint64_t cap = space_limit_chain_cap(a);
    WCHAR canon[32];
    swprintf(canon, 32, L"%llu", mb);
    SetWindowTextW(a->le_space, canon);

    WCHAR msg[512];
    if (has_free) {
        uint64_t free_mb = free_bytes / (1024ULL * 1024ULL);
        uint64_t third_mb = free_bytes / 3 / (1024ULL * 1024ULL);
        swprintf(msg, 512,
                 L"设置成功！\n\n预留空间上限：%llu MB（约可保存 %llu 条指针链）\n所在磁盘剩余空间：约 %llu MB\n建议不要多于磁盘剩余空间的三分之一（约 %llu MB）。",
                 mb, (unsigned long long)cap, (unsigned long long)free_mb, (unsigned long long)third_mb);
    } else {
        swprintf(msg, 512,
                 L"设置成功！\n\n预留空间上限：%llu MB（约可保存 %llu 条指针链）\n建议不要多于磁盘剩余空间的三分之一。",
                 mb, (unsigned long long)cap);
    }
    MessageBoxW(a->hwnd, msg, L"预留物理空间上限", MB_OK | MB_ICONINFORMATION);

    WCHAR st[200];
    swprintf(st, 200, L"预留空间上限已设为 %llu MB（约 %llu 条指针链），指针链保存/截断将按此空间上限执行。",
             mb, (unsigned long long)cap);
    set_status(a, st);
}

static void on_save_cfg(App* a) {
    WCHAR path[MAX_PATH];
    get_exe_rel_path(ENTRIES_FILE, path, MAX_PATH);
    if (entries_file_save(path, a->entries, a->entry_count)) {
        WCHAR msg[MAX_PATH + 32];
        swprintf(msg, MAX_PATH + 32, L"已保存 %d 条配置到 %ls。", a->entry_count, path);
        set_status(a, msg);
    } else {
        WCHAR msg[MAX_PATH + 32];
        swprintf(msg, MAX_PATH + 32, L"保存配置失败：%ls", path);
        set_status(a, msg);
    }
}

static void on_load_cfg(App* a) {
    WCHAR path[MAX_PATH];
    get_exe_rel_path(ENTRIES_FILE, path, MAX_PATH);
    int n = entries_file_load(path, a->entries, MT_MAX_ENTRIES);
    if (n < 0) {
        /* 兼容旧版 entries.txt */
        WCHAR old_path[MAX_PATH];
        get_exe_rel_path(L"entries.txt", old_path, MAX_PATH);
        n = entries_file_load(old_path, a->entries, MT_MAX_ENTRIES);
    }
    if (n >= 0) {
        a->entry_count = n;
        refresh_entries_listbox(a);
        WCHAR msg[160];
        swprintf(msg, 160, L"已加载 %d 条配置（%ls）。", n, ENTRIES_FILE);
        set_status(a, msg);
    } else {
        set_status(a, L"尚未保存配置文件（entries.json）。");
    }
}

static void on_scan_write(App* a) {
    if (!backend_is_attached(a->backend)) {
        set_status(a, L"请先附加目标进程。");
        return;
    }
    int idx = (int)SendMessageW(a->lb_scan, LB_GETCURSEL, 0, 0);
    if (idx < 0 || idx >= a->scan_result_count) {
        set_status(a, L"请先在上方扫描结果列表中选中一个地址。");
        return;
    }
    WCHAR buf[128];
    double val = 0.0;
    GetWindowTextW(a->le_scan_write, buf, 128);
    if (!parse_double_w(buf, &val)) {
        set_status(a, L"请输入有效的写入数值。");
        return;
    }
    uint64_t addr = a->scan_results[idx].addr;
    ValType t = get_selected_type(a);
    if (backend_write_value(a->backend, addr, t, val)) {
        WCHAR msg[180];
        if (t == VAL_INT32) {
            swprintf(msg, 180, L"已写入 0x%llX = %lld（观察上方动态数值是否弹回）。",
                     (unsigned long long)addr, (long long)val);
        } else {
            swprintf(msg, 180, L"已写入 0x%llX = %.4f（观察上方动态数值是否弹回）。",
                     (unsigned long long)addr, val);
        }
        set_status(a, msg);
    } else {
        set_status(a, backend_last_error(a->backend));
    }
}

static void on_live_scan_timer(App* a) {
    if (!backend_is_attached(a->backend) || a->scan_result_count <= 0) return;
    ValType t = get_selected_type(a);
    int sel = (int)SendMessageW(a->lb_scan, LB_GETCURSEL, 0, 0);
    int top = (int)SendMessageW(a->lb_scan, LB_GETTOPINDEX, 0, 0);
    bool any_changed = false;
    WCHAR line[128];

    for (int i = 0; i < a->scan_result_count; i++) {
        double cur = 0.0;
        if (!backend_read_value(a->backend, a->scan_results[i].addr, t, &cur)) continue;
        double diff = cur - a->scan_results[i].value;
        if (diff < 0) diff = -diff;
        bool changed = (t == VAL_INT32) ? ((long long)cur != (long long)a->scan_results[i].value) : (diff > 1e-4);
        if (!changed) continue;
        if (!any_changed) {
            SendMessageW(a->lb_scan, WM_SETREDRAW, FALSE, 0);
            any_changed = true;
        }
        a->scan_results[i].value = cur;
        if (t == VAL_INT32) {
            swprintf(line, 128, L"0x%llX    =    %lld",
                     (unsigned long long)a->scan_results[i].addr, (long long)cur);
        } else {
            swprintf(line, 128, L"0x%llX    =    %.4f",
                     (unsigned long long)a->scan_results[i].addr, cur);
        }
        SendMessageW(a->lb_scan, LB_DELETESTRING, (WPARAM)i, 0);
        SendMessageW(a->lb_scan, LB_INSERTSTRING, (WPARAM)i, (LPARAM)line);
    }
    if (any_changed) {
        if (sel >= 0 && sel < a->scan_result_count) SendMessageW(a->lb_scan, LB_SETCURSEL, (WPARAM)sel, 0);
        if (top >= 0) SendMessageW(a->lb_scan, LB_SETTOPINDEX, (WPARAM)top, 0);
        SendMessageW(a->lb_scan, WM_SETREDRAW, TRUE, 0);
        InvalidateRect(a->lb_scan, NULL, FALSE);
    }
}

static void on_freeze_timer(App* a) {
    if (!backend_is_attached(a->backend) || a->entry_count <= 0) return;
    bool changed = false;
    for (int i = 0; i < a->entry_count; i++) {
        SavedEntry* e = &a->entries[i];
        uint64_t addr = 0;
        if (!backend_resolve_chain(a->backend, &e->chain, &addr)) continue;
        e->last_resolved_addr = addr;
        if (e->freeze_enabled) {
            backend_write_value(a->backend, addr, e->type, e->freeze_value);
        }
        double cur = 0.0;
        if (backend_read_value(a->backend, addr, e->type, &cur) && cur != e->last_value) {
            e->last_value = cur;
            changed = true;
        }
    }
    if (changed) refresh_entries_listbox(a);
}

/* ======================== 控件创建与自适应布局 ======================== */
/* 原生 EDIT 默认不支持 Ctrl+A 全选，统一用子类补齐：
 * WM_KEYDOWN(VK_A + Ctrl) → EM_SETSEL(0,-1)；
 * 同时吞掉 TranslateMessage 为 Ctrl+A 生成的 WM_CHAR(0x01)，否则 'a' 会被插入并冲掉刚选中的内容。 */
static LRESULT CALLBACK CtrlAEditSub(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR uid, DWORD_PTR ref) {
    (void)uid; (void)ref;
    if (msg == WM_KEYDOWN && wp == 'A') {
        if (GetKeyState(VK_CONTROL) & 0x8000) {
            SendMessageW(h, EM_SETSEL, 0, (LPARAM)-1);
            return 0;
        }
    } else if (msg == WM_CHAR && wp == 1) {
        return 0;
    }
    return DefSubclassProc(h, msg, wp, lp);
}

static void install_ctrl_a(HWND hEdit) {
    if (hEdit) SetWindowSubclass(hEdit, CtrlAEditSub, 1, 0);
}

static HWND mk(App* a, DWORD ex, const WCHAR* cls, const WCHAR* txt, DWORD st, int id, HFONT f) {
    HWND hw = CreateWindowExW(ex, cls, txt, WS_CHILD | WS_VISIBLE | st,
                              0, 0, 10, 10, a->hwnd, (HMENU)(INT_PTR)id, g_hinst, NULL);
    if (hw && f) SendMessageW(hw, WM_SETFONT, (WPARAM)f, TRUE);
    if (hw && _wcsicmp(cls, L"EDIT") == 0) install_ctrl_a(hw);
    return hw;
}

static void init_ui(App* a) {
    /* 顶部栏：搜索 + 仅窗口程序 + 下拉列表 */
    a->grp_proc = mk(a, 0, L"BUTTON", L"目标进程（类似 CE 应用/进程筛选）", BS_GROUPBOX, 0, a->font);
    a->lbl_pfilter = mk(a, 0, L"STATIC", L"搜索:", SS_CENTERIMAGE, 0, a->font);
    a->le_proc_filter = mk(a, WS_EX_CLIENTEDGE, L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, IDC_LE_PROC_FILTER, a->font);
    a->chk_windowed = mk(a, 0, L"BUTTON", L"仅显示有窗口程序", BS_AUTOCHECKBOX | WS_TABSTOP, IDC_CHK_WINDOWED, a->font);
    SendMessageW(a->chk_windowed, BM_SETCHECK, BST_CHECKED, 0); /* 默认仅显示桌面应用窗口，去掉大量后台重复项 */
    a->lbl_proc_count = mk(a, 0, L"STATIC", L"显示 0 / 0", SS_CENTERIMAGE | SS_RIGHT, IDC_LBL_PROC_COUNT, a->font);

    a->cb_proc = mk(a, 0, L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, IDC_CB_PROC, a->font);
    a->btn_refresh = mk(a, 0, L"BUTTON", L"刷新", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_REFRESH, a->font);
    a->btn_attach = mk(a, 0, L"BUTTON", L"附加进程", BS_OWNERDRAW | WS_TABSTOP, IDC_BTN_ATTACH, a->font);
    a->lbl_arch = mk(a, 0, L"STATIC", L"未附加", SS_CENTERIMAGE | SS_CENTER, IDC_LBL_ARCH, a->font_bold);

    /* 左上：数值扫描 */
    a->grp_scan = mk(a, 0, L"BUTTON", L"1. 数值扫描 (定位动态地址)", BS_GROUPBOX, 0, a->font);
    a->lbl_type = mk(a, 0, L"STATIC", L"类型:", SS_CENTERIMAGE, 0, a->font);
    a->cb_type = mk(a, 0, L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, IDC_CB_TYPE, a->font);
    SendMessageW(a->cb_type, CB_ADDSTRING, 0, (LPARAM)L"4字节 (int32)");
    SendMessageW(a->cb_type, CB_ADDSTRING, 0, (LPARAM)L"float");
    SendMessageW(a->cb_type, CB_ADDSTRING, 0, (LPARAM)L"double");
    SendMessageW(a->cb_type, CB_SETCURSEL, 0, 0);

    a->lbl_sval = mk(a, 0, L"STATIC", L"数值:", SS_CENTERIMAGE, 0, a->font);
    a->le_scan_val = mk(a, WS_EX_CLIENTEDGE, L"EDIT", L"100", ES_AUTOHSCROLL | WS_TABSTOP, IDC_LE_SCAN_VAL, a->font);
    a->btn_scan_first = mk(a, 0, L"BUTTON", L"首次扫描", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_SCAN_FIRST, a->font);
    a->btn_scan_next = mk(a, 0, L"BUTTON", L"二次过滤", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_SCAN_NEXT, a->font);
    a->btn_scan_reset = mk(a, 0, L"BUTTON", L"重置", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_SCAN_RESET, a->font);
    a->lb_scan = mk(a, WS_EX_CLIENTEDGE, L"LISTBOX", L"", LBS_NOTIFY | WS_VSCROLL | WS_TABSTOP, IDC_LB_SCAN, a->font);
    a->lbl_scan_write = mk(a, 0, L"STATIC", L"改值:", SS_CENTERIMAGE, 0, a->font);
    a->le_scan_write = mk(a, WS_EX_CLIENTEDGE, L"EDIT", L"999", ES_AUTOHSCROLL | WS_TABSTOP, IDC_LE_SCAN_WRITE, a->font);
    a->btn_scan_write = mk(a, 0, L"BUTTON", L"写入选中", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_SCAN_WRITE, a->font);

    /* 左下：指针链回溯与交集校验 */
    a->grp_ptr = mk(a, 0, L"BUTTON", L"2. 指针回溯与重启交集校验", BS_GROUPBOX, 0, a->font);
    a->lbl_taddr = mk(a, 0, L"STATIC", L"目标地址:", SS_CENTERIMAGE, 0, a->font);
    a->le_target_addr = mk(a, WS_EX_CLIENTEDGE, L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, IDC_LE_TARGET_ADDR, a->font);
    a->lbl_depth = mk(a, 0, L"STATIC", L"层数:", SS_CENTERIMAGE, 0, a->font);
    a->le_depth = mk(a, WS_EX_CLIENTEDGE, L"EDIT", L"4", ES_AUTOHSCROLL | WS_TABSTOP, IDC_LE_DEPTH, a->font);
    a->lbl_moff = mk(a, 0, L"STATIC", L"最大偏移:", SS_CENTERIMAGE, 0, a->font);
    a->le_max_off = mk(a, WS_EX_CLIENTEDGE, L"EDIT", L"0x800", ES_AUTOHSCROLL | WS_TABSTOP, IDC_LE_MAX_OFF, a->font);
    a->btn_ptr_scan = mk(a, 0, L"BUTTON", L"自动指针回溯", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_PTR_SCAN, a->font);
    a->btn_ptr_save = mk(a, 0, L"BUTTON", L"保存 .ptr", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_PTR_SAVE, a->font);
    a->btn_ptr_intersect = mk(a, 0, L"BUTTON", L"加载 .ptr 取交集", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_PTR_INTERSECT, a->font);
    a->btn_ptr_show_all = mk(a, 0, L"BUTTON", L"列出本页全部", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_PTR_SHOW_ALL, a->font);
    a->chk_align4 = mk(a, 0, L"BUTTON", L"仅4字节对齐偏移", BS_AUTOCHECKBOX | WS_TABSTOP, IDC_CHK_ALIGN4, a->font);
    SendMessageW(a->chk_align4, BM_SETCHECK, BST_CHECKED, 0);
    a->btn_ptr_prev = mk(a, 0, L"BUTTON", L"上一页", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_PTR_PREV, a->font);
    a->lbl_ptr_page = mk(a, 0, L"STATIC", L"第 0 / 0 页", SS_CENTERIMAGE | SS_CENTER, IDC_LBL_PTR_PAGE, a->font);
    a->btn_ptr_next = mk(a, 0, L"BUTTON", L"下一页", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_PTR_NEXT, a->font);
    /* 预留物理空间上限：以磁盘空间大小限制指针链落盘/保存总量（默认约 1GB） */
    a->lbl_space = mk(a, 0, L"STATIC", L"预留空间:", SS_CENTERIMAGE, 0, a->font);
    WCHAR def_space[32];
    swprintf(def_space, 32, L"%llu",
             (unsigned long long)(a->space_limit_bytes / (1024ULL * 1024ULL)));
    a->le_space = mk(a, WS_EX_CLIENTEDGE, L"EDIT", def_space,
                     ES_AUTOHSCROLL | ES_NUMBER | WS_TABSTOP, IDC_LE_SPACE, a->font);
    a->lbl_space_unit = mk(a, 0, L"STATIC", L"MB", SS_CENTERIMAGE, 0, a->font);
    a->btn_space_confirm = mk(a, 0, L"BUTTON", L"确认", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_SPACE_CONFIRM, a->font);
    a->lb_chains = mk(a, WS_EX_CLIENTEDGE, L"LISTBOX", L"", LBS_NOTIFY | WS_VSCROLL | WS_HSCROLL | WS_TABSTOP, IDC_LB_CHAINS, a->font);

    /* 右侧：配置保存 + 直接修改/锁定 */
    a->grp_ent = mk(a, 0, L"BUTTON", L"3. 已保存条目 (直达修改 / 锁定)", BS_GROUPBOX, 0, a->font);
    a->lbl_ename = mk(a, 0, L"STATIC", L"名称:", SS_CENTERIMAGE, 0, a->font);
    a->le_entry_name = mk(a, WS_EX_CLIENTEDGE, L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, IDC_LE_ENTRY_NAME, a->font);
    a->btn_add_entry = mk(a, 0, L"BUTTON", L"添加选中指针链", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_ADD_ENTRY, a->font);
    a->lb_entries = mk(a, WS_EX_CLIENTEDGE, L"LISTBOX", L"", LBS_NOTIFY | WS_VSCROLL | WS_HSCROLL | WS_TABSTOP, IDC_LB_ENTRIES, a->font);
    a->lbl_wval = mk(a, 0, L"STATIC", L"目标值:", SS_CENTERIMAGE, 0, a->font);
    a->le_write_val = mk(a, WS_EX_CLIENTEDGE, L"EDIT", L"999", ES_AUTOHSCROLL | WS_TABSTOP, IDC_LE_WRITE_VAL, a->font);
    a->btn_write_once = mk(a, 0, L"BUTTON", L"单次写入", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_WRITE_ONCE, a->font);
    a->btn_freeze_toggle = mk(a, 0, L"BUTTON", L"切换锁定", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_FREEZE_TOGGLE, a->font);
    a->btn_rename_entry = mk(a, 0, L"BUTTON", L"重命名", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_RENAME_ENTRY, a->font);
    a->btn_del_entry = mk(a, 0, L"BUTTON", L"删除条目", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_DEL_ENTRY, a->font);
    a->btn_save_cfg = mk(a, 0, L"BUTTON", L"保存配置", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_SAVE_CFG, a->font);
    a->btn_load_cfg = mk(a, 0, L"BUTTON", L"重新加载", BS_PUSHBUTTON | WS_TABSTOP, IDC_BTN_LOAD_CFG, a->font);

    a->lbl_status = mk(a, 0, L"STATIC", L"就绪。", SS_CENTERIMAGE | SS_LEFT, IDC_LBL_STATUS, a->font);
}

static void app_layout(App* a) {
    if (!a || !a->hwnd || !a->grp_proc || a->layout_busy) return;
    a->layout_busy = TRUE;

    RECT rc;
    GetClientRect(a->hwnd, &rc);
    int cw = rc.right, ch = rc.bottom;
    int pad = 10;
    int top_h = 88;
    int status_h = 24;

    /* 顶部栏：两行 */
    MoveWindow(a->grp_proc, pad, pad, cw - pad * 2, top_h, TRUE);
    int r1y = pad + 21;
    int x = pad + 12;
    MoveWindow(a->lbl_pfilter, x, r1y, 38, 22, TRUE); x += 40;
    MoveWindow(a->le_proc_filter, x, r1y, 240, 22, TRUE); x += 252;
    MoveWindow(a->chk_windowed, x, r1y, 150, 22, TRUE);
    MoveWindow(a->lbl_proc_count, cw - pad - 12 - 140, r1y, 140, 22, TRUE);

    int r2y = pad + 51;
    int arch_w = 110, attach_w = 100, ref_w = 72;
    int cb_w = cw - pad * 2 - 24 - ref_w - attach_w - arch_w - 24;
    if (cb_w < 160) cb_w = 160;
    x = pad + 12;
    MoveWindow(a->cb_proc, x, r2y, cb_w, 280, TRUE); x += cb_w + 8;
    MoveWindow(a->btn_refresh, x, r2y, ref_w, 25, TRUE); x += ref_w + 8;
    MoveWindow(a->btn_attach, x, r2y, attach_w, 25, TRUE); x += attach_w + 8;
    MoveWindow(a->lbl_arch, x, r2y, arch_w, 25, TRUE);

    /* 主体双列 */
    int body_y = pad + top_h + 8;
    int body_h = ch - body_y - status_h - 8;
    if (body_h < 300) body_h = 300;
    int left_w = (cw - pad * 3) * 48 / 100;
    int right_x = pad * 2 + left_w;
    int right_w = cw - right_x - pad;

    int scan_h = body_h * 46 / 100;
    int ptr_y = body_y + scan_h + 8;
    int ptr_h = body_h - scan_h - 8;

    /* 1. 数值扫描 */
    MoveWindow(a->grp_scan, pad, body_y, left_w, scan_h, TRUE);
    int y = body_y + 24;
    MoveWindow(a->lbl_type, pad + 12, y, 36, 24, TRUE);
    MoveWindow(a->cb_type, pad + 50, y, 128, 180, TRUE);
    MoveWindow(a->lbl_sval, pad + 188, y, 36, 24, TRUE);
    int sv_w = left_w - 224 - 14;
    if (sv_w < 60) sv_w = 60;
    MoveWindow(a->le_scan_val, pad + 226, y, sv_w, 24, TRUE);
    y += 32;
    int bw = (left_w - 24 - 16) / 3;
    MoveWindow(a->btn_scan_first, pad + 12, y, bw, 26, TRUE);
    MoveWindow(a->btn_scan_next, pad + 12 + bw + 8, y, bw, 26, TRUE);
    MoveWindow(a->btn_scan_reset, pad + 12 + (bw + 8) * 2, y, bw, 26, TRUE);
    y += 34;
    int sw_row_h = 34;
    MoveWindow(a->lb_scan, pad + 12, y, left_w - 24, scan_h - (y - body_y) - sw_row_h - 6, TRUE);
    int swy = body_y + scan_h - sw_row_h + 2;
    MoveWindow(a->lbl_scan_write, pad + 12, swy, 38, 24, TRUE);
    int sw_btn_w = 96;
    MoveWindow(a->le_scan_write, pad + 52, swy, left_w - 52 - sw_btn_w - 20, 24, TRUE);
    MoveWindow(a->btn_scan_write, pad + left_w - 12 - sw_btn_w, swy, sw_btn_w, 26, TRUE);

    /* 2. 指针回溯与交集 */
    MoveWindow(a->grp_ptr, pad, ptr_y, left_w, ptr_h, TRUE);
    y = ptr_y + 24;
    MoveWindow(a->lbl_taddr, pad + 12, y, 64, 24, TRUE);
    MoveWindow(a->le_target_addr, pad + 78, y, left_w - 78 - 222, 24, TRUE);
    int dx = pad + left_w - 210;
    MoveWindow(a->lbl_depth, dx, y, 36, 24, TRUE);
    MoveWindow(a->le_depth, dx + 38, y, 36, 24, TRUE);
    MoveWindow(a->lbl_moff, dx + 82, y, 60, 24, TRUE);
    MoveWindow(a->le_max_off, dx + 144, y, 54, 24, TRUE);
    y += 32;
    int pbw = (left_w - 24 - 24) / 4;
    MoveWindow(a->btn_ptr_scan, pad + 12, y, pbw, 26, TRUE);
    MoveWindow(a->btn_ptr_save, pad + 12 + pbw + 8, y, pbw, 26, TRUE);
    MoveWindow(a->btn_ptr_intersect, pad + 12 + (pbw + 8) * 2, y, pbw, 26, TRUE);
    MoveWindow(a->btn_ptr_show_all, pad + 12 + (pbw + 8) * 3, y, pbw, 26, TRUE);
    y += 32;
    MoveWindow(a->chk_align4, pad + 12, y, 130, 22, TRUE);
    int px = pad + left_w - 12 - 64 - 84 - 64 - 12;
    MoveWindow(a->btn_ptr_prev, px, y, 64, 24, TRUE);
    MoveWindow(a->lbl_ptr_page, px + 70, y, 84, 24, TRUE);
    MoveWindow(a->btn_ptr_next, px + 160, y, 64, 24, TRUE);
    y += 30;
    MoveWindow(a->lbl_space, pad + 12, y, 70, 24, TRUE);
    MoveWindow(a->le_space, pad + 86, y, 90, 24, TRUE);
    MoveWindow(a->lbl_space_unit, pad + 180, y, 28, 24, TRUE);
    MoveWindow(a->btn_space_confirm, pad + 214, y, 64, 24, TRUE);
    y += 30;
    MoveWindow(a->lb_chains, pad + 12, y, left_w - 24, ptr_h - (y - ptr_y) - 10, TRUE);

    /* 3. 已保存条目 */
    MoveWindow(a->grp_ent, right_x, body_y, right_w, body_h, TRUE);
    y = body_y + 24;
    MoveWindow(a->lbl_ename, right_x + 12, y, 40, 24, TRUE);
    int add_w = 128;
    MoveWindow(a->le_entry_name, right_x + 54, y, right_w - 54 - add_w - 20, 24, TRUE);
    MoveWindow(a->btn_add_entry, right_x + right_w - 12 - add_w, y, add_w, 26, TRUE);
    y += 34;
    int ctrl_h = 74;
    MoveWindow(a->lb_entries, right_x + 12, y, right_w - 24, body_h - (y - body_y) - ctrl_h - 10, TRUE);

    int cy = body_y + body_h - ctrl_h;
    MoveWindow(a->lbl_wval, right_x + 12, cy, 48, 24, TRUE);
    int rbw = 96;
    MoveWindow(a->le_write_val, right_x + 62, cy, right_w - 62 - rbw * 2 - 28, 24, TRUE);
    MoveWindow(a->btn_write_once, right_x + right_w - 12 - rbw * 2 - 8, cy, rbw, 26, TRUE);
    MoveWindow(a->btn_freeze_toggle, right_x + right_w - 12 - rbw, cy, rbw, 26, TRUE);
    cy += 34;
    int sbw = (right_w - 24 - 24) / 4;
    MoveWindow(a->btn_rename_entry, right_x + 12, cy, sbw, 26, TRUE);
    MoveWindow(a->btn_del_entry, right_x + 12 + sbw + 8, cy, sbw, 26, TRUE);
    MoveWindow(a->btn_save_cfg, right_x + 12 + (sbw + 8) * 2, cy, sbw, 26, TRUE);
    MoveWindow(a->btn_load_cfg, right_x + 12 + (sbw + 8) * 3, cy, sbw, 26, TRUE);

    MoveWindow(a->lbl_status, pad, ch - status_h - 2, cw - pad * 2, status_h, TRUE);
    a->layout_busy = FALSE;
}

static void draw_attach_button(App* a, const DRAWITEMSTRUCT* di) {
    BOOL attached = backend_is_attached(a->backend);
    COLORREF bg = attached ? RGB(215, 242, 220) : GetSysColor(COLOR_BTNFACE);
    HBRUSH br = CreateSolidBrush(bg);
    FillRect(di->hDC, &di->rcItem, br);
    DeleteObject(br);
    FrameRect(di->hDC, &di->rcItem, (HBRUSH)GetStockObject(BLACK_BRUSH));

    WCHAR text[64];
    GetWindowTextW(di->hwndItem, text, 64);
    HGDIOBJ old = SelectObject(di->hDC, a->font_bold);
    SetBkMode(di->hDC, TRANSPARENT);
    SetTextColor(di->hDC, RGB(0, 0, 0));
    RECT rc = di->rcItem;
    if (di->itemState & ODS_SELECTED) OffsetRect(&rc, 1, 1);
    DrawTextW(di->hDC, text, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(di->hDC, old);
}

static LRESULT CALLBACK main_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    App* a = g_app;
    switch (msg) {
    case WM_CREATE:
        if (a) {
            a->hwnd = hwnd;
            init_ui(a);
            app_layout(a);
        }
        return 0;
    case WM_SIZE:
        if (a) app_layout(a);
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* mmi = (MINMAXINFO*)lParam;
        mmi->ptMinTrackSize.x = 980;
        mmi->ptMinTrackSize.y = 690;
        return 0;
    }
    case WM_ERASEBKGND:
        if (a) {
            RECT rc; GetClientRect(hwnd, &rc);
            FillRect((HDC)wParam, &rc, a->bg_brush);
        }
        return 1;
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLORBTN:
        SetBkMode((HDC)wParam, TRANSPARENT);
        return (LRESULT)a->bg_brush;
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX:
        SetBkColor((HDC)wParam, RGB(255, 255, 255));
        SetTextColor((HDC)wParam, RGB(0, 0, 0));
        return (LRESULT)a->white_brush;
    case WM_DRAWITEM: {
        DRAWITEMSTRUCT* di = (DRAWITEMSTRUCT*)lParam;
        if (di && di->CtlID == IDC_BTN_ATTACH) {
            draw_attach_button(a, di);
            return TRUE;
        }
        break;
    }
    case WM_TIMER:
        if (wParam == TIMER_FREEZE && a) on_freeze_timer(a);
        else if (wParam == TIMER_LIVE_SCAN && a) on_live_scan_timer(a);
        return 0;
    case WM_APP_PTR_PROGRESS:
        if (a && a->ptr_scanning) {
            WCHAR msg[240];
            swprintf(msg, 240,
                     L"正在后台回溯 第 %d/%d 层 ｜ 已找到 %d 条（非系统 %d，系统 %d）｜ 当前层节点 %d ｜ 可点「取消回溯」",
                     a->ptr_prog_lvl, a->ptr_prog_max, a->ptr_prog_total,
                     a->ptr_prog_game, a->ptr_prog_sys, a->ptr_prog_nodes);
            set_status(a, msg);
        }
        return 0;
    case WM_APP_PTR_DONE:
        if (a) on_ptr_scan_done(a);
        return 0;
    case WM_COMMAND: {
        int id = LOWORD(wParam);
        int code = HIWORD(wParam);
        if (id == IDC_LE_PROC_FILTER && code == EN_CHANGE) {
            populate_proc_combo(a);
            return 0;
        }
        if (id == IDC_CHK_WINDOWED && code == BN_CLICKED) {
            populate_proc_combo(a);
            return 0;
        }
        if (id == IDC_LB_ENTRIES && code == LBN_SELCHANGE) {
            int idx = (int)SendMessageW(a->lb_entries, LB_GETCURSEL, 0, 0);
            if (idx >= 0 && idx < a->entry_count) {
                SetWindowTextW(a->le_entry_name, a->entries[idx].name);
            }
            return 0;
        }
        if (id == IDC_LB_SCAN && code == LBN_DBLCLK) {
            int idx = (int)SendMessageW(a->lb_scan, LB_GETCURSEL, 0, 0);
            if (idx >= 0 && idx < a->scan_result_count) {
                WCHAR addr_str[64];
                swprintf(addr_str, 64, L"0x%llX", (unsigned long long)a->scan_results[idx].addr);
                SetWindowTextW(a->le_target_addr, addr_str);
                set_status(a, L"已将双击选中的地址填入目标地址框。");
            }
            return 0;
        }
        switch (id) {
        case IDC_BTN_REFRESH:       refresh_procs(a); break;
        case IDC_BTN_ATTACH:        on_attach_toggle(a); break;
        case IDC_BTN_SCAN_FIRST:    on_scan_first(a); break;
        case IDC_BTN_SCAN_NEXT:     on_scan_next(a); break;
        case IDC_BTN_SCAN_RESET:    on_scan_reset(a); break;
        case IDC_BTN_SCAN_WRITE:    on_scan_write(a); break;
        case IDC_BTN_PTR_SCAN:      on_ptr_scan(a); break;
        case IDC_BTN_PTR_SAVE:      on_ptr_save(a); break;
        case IDC_BTN_PTR_INTERSECT: on_ptr_intersect(a); break;
        case IDC_BTN_PTR_PREV:      on_ptr_page(a, -1); break;
        case IDC_BTN_PTR_NEXT:      on_ptr_page(a, +1); break;
        case IDC_BTN_SPACE_CONFIRM: on_space_confirm(a); break;
        case IDC_BTN_PTR_SHOW_ALL:
            if (a->chain_count > 0) {
                refresh_chain_listbox(a, TRUE);
                WCHAR msg[128];
                swprintf(msg, 128, L"已展开列出全部 %d 条候选指针链。", a->chain_count);
                set_status(a, msg);
            }
            break;
        case IDC_BTN_ADD_ENTRY:     on_add_entry(a); break;
        case IDC_BTN_WRITE_ONCE:    on_write_once(a); break;
        case IDC_BTN_FREEZE_TOGGLE: on_freeze_toggle(a); break;
        case IDC_BTN_RENAME_ENTRY:  on_rename_entry(a); break;
        case IDC_BTN_DEL_ENTRY:     on_del_entry(a); break;
        case IDC_BTN_SAVE_CFG:      on_save_cfg(a); break;
        case IDC_BTN_LOAD_CFG:      on_load_cfg(a); break;
        default: break;
        }
        return 0;
    }
    case WM_CLOSE:
        if (a) auto_save_cfg(a);
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, TIMER_FREEZE);
        KillTimer(hwnd, TIMER_LIVE_SCAN);
        if (a && a->ptr_thread) {
            InterlockedExchange(&a->ptr_cancel, 1);
            WaitForSingleObject(a->ptr_thread, 3000);
            CloseHandle(a->ptr_thread);
            a->ptr_thread = NULL;
        }
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static HFONT make_font(int px, BOOL bold) {
    return CreateFontW(px, 0, 0, 0, bold ? FW_BOLD : FW_NORMAL,
                       FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                       OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                       CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei UI");
}

static BOOL is_running_as_admin(void) {
    BOOL is_admin = FALSE;
    PSID admin_group = NULL;
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&nt_auth, 2,
            SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
            0, 0, 0, 0, 0, 0, &admin_group)) {
        CheckTokenMembership(NULL, admin_group, &is_admin);
        FreeSid(admin_group);
    }
    return is_admin;
}

static BOOL try_relaunch_as_admin(int nShow) {
    WCHAR exe_path[MAX_PATH] = {0};
    DWORD len = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return FALSE;

    SHELLEXECUTEINFOW sei;
    ZeroMemory(&sei, sizeof(sei));
    sei.cbSize = sizeof(sei);
    sei.lpVerb = L"runas";
    sei.lpFile = exe_path;
    sei.lpParameters = L"--no-elevate";
    sei.nShow = nShow;
    return ShellExecuteExW(&sei);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrev, PWSTR pCmd, int nShow) {
    (void)hPrev;
    g_hinst = hInstance;

    BOOL skip_elevate = (pCmd && wcsstr(pCmd, L"--no-elevate") != NULL);
    if (!skip_elevate && !is_running_as_admin()) {
        if (try_relaunch_as_admin(nShow)) {
            return 0;
        }
        if (MessageBoxW(NULL,
                L"未获得管理员权限，可能无法列出所有进程。是否继续打开？",
                APP_TITLE, MB_YESNO | MB_ICONWARNING) != IDYES) {
            return 0;
        }
    }

    App* a = (App*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(App));
    if (!a) return 1;
    a->backend = backend_create();
    a->chains = (PointerChain*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (size_t)MT_MAX_CHAINS * sizeof(PointerChain));
    if (!a->chains) { backend_destroy(a->backend); HeapFree(GetProcessHeap(), 0, a); return 1; }
    a->bg_brush = GetSysColorBrush(COLOR_BTNFACE);
    a->white_brush = GetSysColorBrush(COLOR_WINDOW);
    a->font = make_font(-13, FALSE);
    a->font_bold = make_font(-13, TRUE);
    space_limit_load(a);
    g_app = a;

    WNDCLASSW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = main_proc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = MAIN_CLASS;
    if (!RegisterClassW(&wc)) {
        backend_destroy(a->backend);
        HeapFree(GetProcessHeap(), 0, a);
        return 1;
    }

    RECT wr = {0, 0, 1140, 740};
    AdjustWindowRectEx(&wr, WS_OVERLAPPEDWINDOW, FALSE, 0);
    HWND hwnd = CreateWindowExW(0, MAIN_CLASS, APP_TITLE, WS_OVERLAPPEDWINDOW,
                                CW_USEDEFAULT, CW_USEDEFAULT,
                                wr.right - wr.left, wr.bottom - wr.top,
                                NULL, NULL, hInstance, NULL);
    if (!hwnd) {
        backend_destroy(a->backend);
        HeapFree(GetProcessHeap(), 0, a);
        return 1;
    }

    refresh_procs(a);
    on_load_cfg(a);
    SetTimer(hwnd, TIMER_FREEZE, 100, NULL);
    SetTimer(hwnd, TIMER_LIVE_SCAN, 500, NULL);

    ShowWindow(hwnd, nShow);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (a->font) DeleteObject(a->font);
    if (a->font_bold) DeleteObject(a->font_bold);
    backend_destroy(a->backend);
    if (a->chains) HeapFree(GetProcessHeap(), 0, a->chains);
    HeapFree(GetProcessHeap(), 0, a);
    g_app = NULL;
    return (int)msg.wParam;
}
