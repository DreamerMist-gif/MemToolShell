/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026-2027 DreamerMist
 * MemToolShell - https://github.com/DreamerMist-gif/MemToolShell
 */
#ifndef MEM_BACKEND_H
#define MEM_BACKEND_H

#include "mem_types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct BackendCtx BackendCtx;

/* 生命周期管理 */
BackendCtx* backend_create(void);
void backend_destroy(BackendCtx* ctx);

/* 最近一次错误信息（UTF-16 文本） */
const wchar_t* backend_last_error(const BackendCtx* ctx);

/* 目标进程管理 */
int  backend_list_processes(BackendCtx* ctx, ProcInfo* out, int max_count);
bool backend_attach(BackendCtx* ctx, uint32_t pid, const wchar_t* exe_name, bool* out_is_64bit);
void backend_detach(BackendCtx* ctx);
bool backend_is_attached(const BackendCtx* ctx);
bool backend_is_64bit(const BackendCtx* ctx);

/* 数值扫描 */
int  backend_scan_first(BackendCtx* ctx, ValType type, double target, ValueItem* out, int max_out);
int  backend_scan_next(BackendCtx* ctx, ValType type, double target, ValueItem* out, int max_out);
void backend_scan_reset(BackendCtx* ctx);
int  backend_scan_count(const BackendCtx* ctx);

/* 指针链回溯与交集校验 */
int  backend_pointer_scan(BackendCtx* ctx, uint64_t target_addr, const PtrScanConfig* cfg,
                          PointerChain* out, int max_out);
int  backend_pointer_intersect(BackendCtx* ctx, uint64_t new_target_addr,
                               const PointerChain* in_chains, int in_count,
                               PointerChain* out_chains, int max_out);

/* 指针链解析与读写 */
bool backend_resolve_chain(BackendCtx* ctx, const PointerChain* chain, uint64_t* out_addr);
bool backend_read_value(BackendCtx* ctx, uint64_t addr, ValType type, double* out_val);
bool backend_write_value(BackendCtx* ctx, uint64_t addr, ValType type, double new_val);

#ifdef __cplusplus
}
#endif

#endif /* MEM_BACKEND_H */
