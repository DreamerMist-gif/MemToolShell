/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026-2027 DreamerMist
 * MemToolShell - https://github.com/DreamerMist-gif/MemToolShell
 */
#ifndef CONFIG_STORE_H
#define CONFIG_STORE_H

#include "mem_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 格式化/解析指针链文本: module.exe+0x1A2B30|0x20,0x40 */
void chain_format_w(const PointerChain* chain, wchar_t* out, int out_cap);
bool chain_parse_w(const wchar_t* text, PointerChain* out);

/* 候选指针链 .ptr 文件读写 */
bool ptr_file_save(const wchar_t* path, const PointerChain* chains, int count);
int  ptr_file_load(const wchar_t* path, PointerChain* out, int max_out);

/* 已保存条目配置文件读写 (UTF-8) */
bool entries_file_save(const wchar_t* path, const SavedEntry* entries, int count);
int  entries_file_load(const wchar_t* path, SavedEntry* out, int max_out);

#ifdef __cplusplus
}
#endif

#endif /* CONFIG_STORE_H */
