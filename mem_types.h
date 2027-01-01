/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026-2027 DreamerMist
 * MemToolShell - https://github.com/DreamerMist-gif/MemToolShell
 */
#ifndef MEM_TYPES_H
#define MEM_TYPES_H

#include <stdint.h>
#include <stdbool.h>
#include <wchar.h>

#define MT_MAX_NAME       128
#define MT_MAX_MODULE     128
#define MT_MAX_OFFSETS    8
#define MT_MAX_PROCS      2048
#define MT_MAX_MATCHES    2000
#define MT_MAX_CHAINS     50000
#define MT_MAX_ENTRIES    128

typedef enum {
    VAL_INT32  = 0,
    VAL_FLOAT  = 1,
    VAL_DOUBLE = 2
} ValType;

typedef struct {
    uint32_t pid;
    wchar_t exe_name[MT_MAX_NAME];
} ProcInfo;

typedef struct {
    uint64_t addr;
    double value;
} ValueItem;

typedef struct {
    wchar_t module_name[MT_MAX_MODULE];
    uint64_t base_offset;
    int32_t offsets[MT_MAX_OFFSETS];
    int offset_count;
} PointerChain;

typedef struct {
    wchar_t name[MT_MAX_NAME];
    wchar_t exe_name[MT_MAX_NAME];
    ValType type;
    PointerChain chain;
    double freeze_value;
    bool freeze_enabled;
    uint64_t last_resolved_addr;
    double last_value;
} SavedEntry;

typedef bool (*PtrChunkFlushFn)(const PointerChain* chains, int count, void* user);
typedef void (*PtrProgressFn)(int cur_level, int max_level, int total_found,
                              int non_sys, int sys, int node_count, void* user);

typedef struct {
    int max_depth;
    uint32_t max_offset;
    int max_results;
    bool align4_only;
    PtrChunkFlushFn on_flush;
    void* flush_user;
    int max_total_results;
    PtrProgressFn on_progress;
    void* progress_user;
    volatile long* cancel_flag;
} PtrScanConfig;

#endif /* MEM_TYPES_H */
