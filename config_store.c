/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026-2027 DreamerMist
 * MemToolShell - https://github.com/DreamerMist-gif/MemToolShell
 */
#include "config_store.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void wcopy_safe(wchar_t* dst, int cap, const wchar_t* src) {
    if (cap <= 0) return;
    if (!src) { dst[0] = 0; return; }
    wcsncpy(dst, src, (size_t)(cap - 1));
    dst[cap - 1] = 0;
}

void chain_format_w(const PointerChain* chain, wchar_t* out, int out_cap) {
    if (!chain || !out || out_cap <= 0) return;
    int pos = swprintf(out, (size_t)out_cap, L"%ls+0x%llX",
                       chain->module_name[0] ? chain->module_name : L"unknown",
                       (unsigned long long)chain->base_offset);
    if (pos < 0 || pos >= out_cap) return;
    if (chain->offset_count > 0) {
        pos += swprintf(out + pos, (size_t)(out_cap - pos), L"|");
        for (int i = 0; i < chain->offset_count && pos < out_cap - 1; i++) {
            int32_t off = chain->offsets[i];
            if (i > 0) pos += swprintf(out + pos, (size_t)(out_cap - pos), L",");
            if (off < 0) {
                pos += swprintf(out + pos, (size_t)(out_cap - pos), L"-0x%X", (unsigned)(-off));
            } else {
                pos += swprintf(out + pos, (size_t)(out_cap - pos), L"0x%X", (unsigned)off);
            }
        }
    }
}

bool chain_parse_w(const wchar_t* text, PointerChain* out) {
    if (!text || !out) return false;
    ZeroMemory(out, sizeof(*out));

    wchar_t buf[512];
    wcopy_safe(buf, 512, text);

    wchar_t* plus = wcschr(buf, L'+');
    if (!plus) return false;
    *plus = 0;
    wcopy_safe(out->module_name, MT_MAX_MODULE, buf);

    wchar_t* bar = wcschr(plus + 1, L'|');
    if (bar) *bar = 0;

    wchar_t* end = NULL;
    out->base_offset = (uint64_t)wcstoull(plus + 1, &end, 0);
    if (end == plus + 1) return false;

    if (bar && bar[1] != 0) {
        wchar_t* p = bar + 1;
        while (*p && out->offset_count < MT_MAX_OFFSETS) {
            wchar_t* next = wcschr(p, L',');
            if (next) *next = 0;
            out->offsets[out->offset_count++] = (int32_t)wcstol(p, NULL, 0);
            if (!next) break;
            p = next + 1;
        }
    }
    return true;
}

static bool write_utf8_line(FILE* f, const wchar_t* line) {
    int need = WideCharToMultiByte(CP_UTF8, 0, line, -1, NULL, 0, NULL, NULL);
    if (need <= 0) return false;
    char* u8 = (char*)malloc((size_t)need);
    if (!u8) return false;
    WideCharToMultiByte(CP_UTF8, 0, line, -1, u8, need, NULL, NULL);
    fprintf(f, "%s\n", u8);
    free(u8);
    return true;
}

static bool read_utf8_line(FILE* f, wchar_t* out, int out_cap) {
    char u8[2048];
    if (!fgets(u8, sizeof(u8), f)) return false;
    size_t len = strlen(u8);
    while (len > 0 && (u8[len - 1] == '\n' || u8[len - 1] == '\r')) {
        u8[--len] = 0;
    }
    MultiByteToWideChar(CP_UTF8, 0, u8, -1, out, out_cap);
    return true;
}

bool ptr_file_save(const wchar_t* path, const PointerChain* chains, int count) {
    FILE* f = _wfopen(path, L"wb");
    if (!f) return false;
    wchar_t line[512];
    for (int i = 0; i < count; i++) {
        chain_format_w(&chains[i], line, 512);
        write_utf8_line(f, line);
    }
    fclose(f);
    return true;
}

int ptr_file_load(const wchar_t* path, PointerChain* out, int max_out) {
    FILE* f = _wfopen(path, L"rb");
    if (!f) return -1;
    int n = 0;
    wchar_t line[512];
    while (n < max_out && read_utf8_line(f, line, 512)) {
        if (line[0] == 0) continue;
        if (chain_parse_w(line, &out[n])) n++;
    }
    fclose(f);
    return n;
}

static void json_write_escaped_w(FILE* f, const wchar_t* s) {
    fputc('"', f);
    if (s) {
        int need = WideCharToMultiByte(CP_UTF8, 0, s, -1, NULL, 0, NULL, NULL);
        if (need > 1) {
            char* u8 = (char*)malloc((size_t)need);
            if (u8) {
                WideCharToMultiByte(CP_UTF8, 0, s, -1, u8, need, NULL, NULL);
                for (const char* p = u8; *p; p++) {
                    unsigned char ch = (unsigned char)*p;
                    if (ch == '"') fputs("\\\"", f);
                    else if (ch == '\\') fputs("\\\\", f);
                    else if (ch == '\n') fputs("\\n", f);
                    else if (ch == '\r') fputs("\\r", f);
                    else if (ch == '\t') fputs("\\t", f);
                    else if (ch >= 0x20) fputc((int)ch, f);
                }
                free(u8);
            }
        }
    }
    fputc('"', f);
}

static const char* json_skip_ws(const char* p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    return p;
}

static const char* json_parse_string_w(const char* p, wchar_t* out, int out_cap) {
    p = json_skip_ws(p);
    if (*p != '"') return NULL;
    p++;
    char u8[1024];
    int n = 0;
    while (*p && *p != '"') {
        char ch = *p++;
        if (ch == '\\' && *p) {
            char e = *p++;
            if (e == '"' || e == '\\' || e == '/') ch = e;
            else if (e == 'n') ch = '\n';
            else if (e == 'r') ch = '\r';
            else if (e == 't') ch = '\t';
            else ch = e;
        }
        if (n < (int)sizeof(u8) - 1) u8[n++] = ch;
    }
    u8[n] = 0;
    if (*p == '"') p++;
    if (out && out_cap > 0) {
        out[0] = 0;
        MultiByteToWideChar(CP_UTF8, 0, u8, -1, out, out_cap);
    }
    return p;
}

static const char* json_parse_number(const char* p, double* out) {
    p = json_skip_ws(p);
    char* end = NULL;
    double v = strtod(p, &end);
    if (end == p) return NULL;
    if (out) *out = v;
    return end;
}

static const char* json_parse_bool(const char* p, bool* out) {
    p = json_skip_ws(p);
    if (strncmp(p, "true", 4) == 0) { if (out) *out = true; return p + 4; }
    if (strncmp(p, "false", 5) == 0) { if (out) *out = false; return p + 5; }
    if (*p == '1') { if (out) *out = true; return p + 1; }
    if (*p == '0') { if (out) *out = false; return p + 1; }
    return NULL;
}

bool entries_file_save(const wchar_t* path, const SavedEntry* entries, int count) {
    FILE* f = _wfopen(path, L"wb");
    if (!f) return false;
    wchar_t chain_str[512];
    fputs("[\n", f);
    for (int i = 0; i < count; i++) {
        const SavedEntry* e = &entries[i];
        chain_format_w(&e->chain, chain_str, 512);
        fputs("  {\n    \"name\": ", f);
        json_write_escaped_w(f, e->name);
        fputs(",\n    \"exe\": ", f);
        json_write_escaped_w(f, e->exe_name);
        fprintf(f, ",\n    \"type\": %d,\n    \"freeze\": %s,\n    \"value\": %.6f,\n    \"chain\": ",
                (int)e->type, e->freeze_enabled ? "true" : "false", e->freeze_value);
        json_write_escaped_w(f, chain_str);
        fprintf(f, "\n  }%s\n", (i + 1 < count) ? "," : "");
    }
    fputs("]\n", f);
    fclose(f);
    return true;
}

static int entries_load_tsv(const wchar_t* path, SavedEntry* out, int max_out) {
    FILE* f = _wfopen(path, L"rb");
    if (!f) return -1;
    int n = 0;
    wchar_t line[1024];
    while (n < max_out && read_utf8_line(f, line, 1024)) {
        if (line[0] == 0) continue;
        wchar_t* cols[6] = {0};
        int c = 0;
        wchar_t* p = line;
        while (c < 6) {
            cols[c++] = p;
            wchar_t* tab = wcschr(p, L'\t');
            if (!tab) break;
            *tab = 0;
            p = tab + 1;
        }
        if (c < 6) continue;
        SavedEntry* e = &out[n];
        ZeroMemory(e, sizeof(*e));
        wcopy_safe(e->name, MT_MAX_NAME, cols[0]);
        wcopy_safe(e->exe_name, MT_MAX_NAME, cols[1]);
        e->type = (ValType)_wtoi(cols[2]);
        e->freeze_enabled = (_wtoi(cols[3]) != 0);
        e->freeze_value = wcstod(cols[4], NULL);
        if (chain_parse_w(cols[5], &e->chain)) n++;
    }
    fclose(f);
    return n;
}

int entries_file_load(const wchar_t* path, SavedEntry* out, int max_out) {
    FILE* f = _wfopen(path, L"rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return 0; }
    char* text = (char*)malloc((size_t)sz + 1);
    if (!text) { fclose(f); return -1; }
    size_t got = fread(text, 1, (size_t)sz, f);
    fclose(f);
    text[got] = 0;

    const char* p = text;
    if ((unsigned char)p[0] == 0xEF && (unsigned char)p[1] == 0xBB && (unsigned char)p[2] == 0xBF) p += 3;
    p = json_skip_ws(p);
    if (*p != '[') {
        free(text);
        return entries_load_tsv(path, out, max_out);
    }
    p++;
    int n = 0;
    while (n < max_out) {
        p = json_skip_ws(p);
        if (!*p || *p == ']') break;
        if (*p == ',') { p++; continue; }
        if (*p != '{') break;
        p++;

        SavedEntry e;
        ZeroMemory(&e, sizeof(e));
        bool has_chain = false;
        while (*p && *p != '}') {
            p = json_skip_ws(p);
            if (*p == ',') { p++; continue; }
            if (*p == '}') break;
            wchar_t key[64] = {0};
            const char* np = json_parse_string_w(p, key, 64);
            if (!np) break;
            p = json_skip_ws(np);
            if (*p != ':') break;
            p++;
            if (wcscmp(key, L"name") == 0) {
                np = json_parse_string_w(p, e.name, MT_MAX_NAME);
            } else if (wcscmp(key, L"exe") == 0) {
                np = json_parse_string_w(p, e.exe_name, MT_MAX_NAME);
            } else if (wcscmp(key, L"type") == 0) {
                double v = 0; np = json_parse_number(p, &v); e.type = (ValType)(int)v;
            } else if (wcscmp(key, L"freeze") == 0) {
                bool b = false; np = json_parse_bool(p, &b); e.freeze_enabled = b;
            } else if (wcscmp(key, L"value") == 0) {
                double v = 0; np = json_parse_number(p, &v); e.freeze_value = v;
            } else if (wcscmp(key, L"chain") == 0) {
                wchar_t cstr[512] = {0};
                np = json_parse_string_w(p, cstr, 512);
                if (np) has_chain = chain_parse_w(cstr, &e.chain);
            } else {
                /* 跳过未知字段的值 */
                p = json_skip_ws(p);
                if (*p == '"') np = json_parse_string_w(p, NULL, 0);
                else { while (*p && *p != ',' && *p != '}') p++; np = p; }
            }
            if (!np) break;
            p = np;
        }
        if (*p == '}') p++;
        if (has_chain) out[n++] = e;
    }
    free(text);
    return n;
}
