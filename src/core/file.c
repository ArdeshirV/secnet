#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#if !defined(_WIN32) && !defined(__APPLE__)
#define _POSIX_C_SOURCE 200809L
#endif
#include "internal/secnet_internal.h"
#include "internal/secnet_frame.h"
#include "internal/secnet_frame_internal.h"
#include "internal/secnet_hash.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_DIRECTORY
#define O_DIRECTORY 0
#endif
#else
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#endif

#ifdef _WIN32
#define secnet_fseek _fseeki64
#define secnet_ftell _ftelli64
#else
#define secnet_fseek fseeko
#define secnet_ftell ftello
#endif

#define XFER_FILE_META   0x03u
#define XFER_FILE_RESUME 0x04u
#define XFER_FILE_DATA   0x05u
#define XFER_FILE_FIN    0x06u
#define XFER_FILE_ERR    0x07u

int secnet_file_hex64_to_bytes(const char *hex, uint8_t out[32]) {
    size_t i;
    if (hex == NULL || strlen(hex) != 64) {
        return -1;
    }
    for (i = 0; i < 32; i++) {
        int hi, lo;
        char a = hex[i * 2], b = hex[i * 2 + 1];
        hi = (a >= '0' && a <= '9') ? a - '0' : (a >= 'a' && a <= 'f') ? a - 'a' + 10 : -1;
        lo = (b >= '0' && b <= '9') ? b - '0' : (b >= 'a' && b <= 'f') ? b - 'a' + 10 : -1;
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

void secnet_file_put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

uint16_t secnet_file_get_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

void secnet_file_put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

uint32_t secnet_file_get_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

void secnet_file_put_u64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[7 - i] = (uint8_t)(v >> (i * 8));
    }
}

uint64_t secnet_file_get_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v = (v << 8) | (uint64_t)p[i];
    }
    return v;
}

int secnet_file_filename_safe(const char *name, size_t len) {
    if (name == NULL || len == 0 || len > SECNET_FILE_NAME_MAX) {
        return 0;
    }
    if ((len == 1 && name[0] == '.') ||
        (len == 2 && name[0] == '.' && name[1] == '.')) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)name[i];
        if (ch == '/' || ch == '\\' || ch == '\0' || ch < 0x20 || ch == 0x7f) {
            return 0;
        }
    }
    return 1;
}

static const char *path_basename(const char *path) {
    const char *base = path;
    for (const char *p = path; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\') {
            base = p + 1;
        }
    }
    return base;
}


#ifndef _WIN32
int secnet_file_open_dir_fd(const char *dir) {
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat stbuf;
    if (fd < 0) {
        return -1;
    }
    if (fstat(fd, &stbuf) != 0 || !S_ISDIR(stbuf.st_mode)) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Returns SECNET_OK when absent, SECNET_ERR_EXISTS when any entry exists,
 * SECNET_ERR_IO on directory errors (including symlinked directory). */
secnet_status_t secnet_file_dest_absent(const char *dir, const char *name) {
    int dirfd = secnet_file_open_dir_fd(dir);
    struct stat stbuf;

    if (dirfd < 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (fstatat(dirfd, name, &stbuf, AT_SYMLINK_NOFOLLOW) == 0) {
        close(dirfd);
        return SECNET_ERR_EXISTS;
    }
    if (errno != ENOENT) {
        close(dirfd);
        return SECNET_ERR_IO;
    }
    close(dirfd);
    return SECNET_OK;
}

/* Opens <dir>/<part> without following symlinks. Returns FILE* or NULL. */
FILE *secnet_file_open_part_file(const char *dir, const char *part,
                            int *out_resuming, uint64_t *out_offset) {
    int dirfd = secnet_file_open_dir_fd(dir);
    int fd;
    struct stat stbuf;
    FILE *fp;

    if (dirfd < 0) {
        return NULL;
    }
    fd = openat(dirfd, part, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        close(dirfd);
        return NULL;
    }
    if (fstat(fd, &stbuf) != 0 || !S_ISREG(stbuf.st_mode)) {
        close(fd);
        close(dirfd);
        return NULL;
    }
    close(dirfd);
    if (out_resuming != NULL) {
        *out_resuming = stbuf.st_size > 0;
    }
    if (out_offset != NULL) {
        *out_offset = (uint64_t)stbuf.st_size;
    }
    fp = fdopen(fd, "r+b");
    if (fp == NULL) {
        close(fd);
        return NULL;
    }
    return fp;
}

/* Publishes <dir>/<part> to <dir>/<name> atomically without overwrite. */
secnet_status_t secnet_file_publish_part_file(const char *dir, const char *part,
                                         const char *name) {
    int dirfd = secnet_file_open_dir_fd(dir);
    secnet_status_t st = SECNET_OK;

    if (dirfd < 0) {
        return SECNET_ERR_IO;
    }
    if (linkat(dirfd, part, dirfd, name, 0) != 0) {
        if (errno == EEXIST) {
            st = SECNET_ERR_EXISTS;
        }
#if defined(__linux__) && defined(__NR_renameat2)
        else if (errno == EPERM || errno == EACCES || errno == EOPNOTSUPP ||
                 errno == ENOSYS) {
            /* SELinux/Android and some filesystems deny hard links; fall back
             * to an atomic no-overwrite rename where the kernel supports it. */
            long rc = syscall(__NR_renameat2, dirfd, part, dirfd, name,
                              RENAME_NOREPLACE);
            if (rc == 0) {
                st = SECNET_OK; /* .part moved; nothing left to unlink */
            } else {
                st = (errno == EEXIST) ? SECNET_ERR_EXISTS : SECNET_ERR_IO;
            }
        }
#endif
        else {
            st = SECNET_ERR_IO;
        }
    } else {
        (void)unlinkat(dirfd, part, 0);
    }
    close(dirfd);
    return st;
}

void secnet_file_remove_part_file(const char *dir, const char *part) {
    int dirfd = secnet_file_open_dir_fd(dir);
    if (dirfd >= 0) {
        (void)unlinkat(dirfd, part, 0);
        close(dirfd);
    }
}
#else
/* ---- Windows: handle-based validation helpers ---- */

static wchar_t *win_utf8_to_wide(const char *s) {
    int n;
    wchar_t *out;
    if (s == NULL) {
        return NULL;
    }
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (n <= 0) {
        return NULL;
    }
    out = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (out == NULL) {
        return NULL;
    }
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, out, n) <= 0) {
        free(out);
        return NULL;
    }
    return out;
}

static wchar_t *win_join_wide(const char *dir, const char *name) {
    wchar_t *wd = win_utf8_to_wide(dir);
    wchar_t *wn = win_utf8_to_wide(name);
    wchar_t *out;
    size_t dl, nl, need_sep;
    if (wd == NULL || wn == NULL) {
        free(wd);
        free(wn);
        return NULL;
    }
    dl = wcslen(wd);
    nl = wcslen(wn);
    need_sep = (dl > 0 && wd[dl - 1] != L'\\' && wd[dl - 1] != L'/') ? 1 : 0;
    out = (wchar_t *)malloc((dl + need_sep + nl + 1) * sizeof(wchar_t));
    if (out == NULL) {
        free(wd);
        free(wn);
        return NULL;
    }
    memcpy(out, wd, dl * sizeof(wchar_t));
    if (need_sep) {
        out[dl] = L'\\';
    }
    memcpy(out + dl + need_sep, wn, (nl + 1) * sizeof(wchar_t));
    free(wd);
    free(wn);
    return out;
}

/* Opens the destination directory without following a reparse point. */
static HANDLE win_open_dir(const char *dir) {
    wchar_t *wd = win_utf8_to_wide(dir);
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION info;
    if (wd == NULL) {
        return INVALID_HANDLE_VALUE;
    }
    h = CreateFileW(wd, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    NULL);
    free(wd);
    if (h == INVALID_HANDLE_VALUE) {
        return h;
    }
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        CloseHandle(h);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

/* Returns malloc'd final normalized path of handle, or NULL. */
static wchar_t *win_final_path(HANDLE h) {
    DWORD cap = GetFinalPathNameByHandleW(h, NULL, 0, FILE_NAME_NORMALIZED);
    wchar_t *buf;
    DWORD n;
    if (cap == 0) {
        return NULL;
    }
    buf = (wchar_t *)malloc((size_t)(cap + 1) * sizeof(wchar_t));
    if (buf == NULL) {
        return NULL;
    }
    n = GetFinalPathNameByHandleW(h, buf, cap + 1, FILE_NAME_NORMALIZED);
    if (n == 0 || n > cap) {
        free(buf);
        return NULL;
    }
    return buf;
}

/* Checks that file handle's final path has dir final path as its parent. */
static int win_handle_contained(HANDLE fh, const wchar_t *dir_final) {
    wchar_t *fp = win_final_path(fh);
    size_t dl;
    int ok = 0;
    if (fp == NULL || dir_final == NULL) {
        free(fp);
        return 0;
    }
    dl = wcslen(dir_final);
    while (dl > 1 && (dir_final[dl - 1] == L'\\' || dir_final[dl - 1] == L'/')) {
        dl--;
    }
    if (_wcsnicmp(fp, dir_final, dl) == 0 &&
        (fp[dl] == L'\\' || fp[dl] == L'/')) {
        const wchar_t *rest = fp + dl + 1;
        ok = (rest[0] != L'\0' && wcschr(rest, L'\\') == NULL &&
              wcschr(rest, L'/') == NULL);
    }
    free(fp);
    return ok;
}

static int win_is_regular_handle(HANDLE h, uint64_t *size_out,
                                 BY_HANDLE_FILE_INFORMATION *out_info) {
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info)) {
        return 0;
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return 0;
    }
    if (size_out != NULL) {
        *size_out = ((uint64_t)info.nFileSizeHigh << 32) | (uint64_t)info.nFileSizeLow;
    }
    if (out_info != NULL) {
        *out_info = info;
    }
    return 1;
}

secnet_status_t secnet_file_dest_absent(const char *dir, const char *name) {
    HANDLE dh;
    HANDLE fh;
    wchar_t *path;
    secnet_status_t st;

    dh = win_open_dir(dir);
    if (dh == INVALID_HANDLE_VALUE) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    path = win_join_wide(dir, name);
    if (path == NULL) {
        CloseHandle(dh);
        return SECNET_ERR_NOMEM;
    }
    fh = CreateFileW(path, FILE_READ_ATTRIBUTES,
                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                     NULL, OPEN_EXISTING,
                     FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                     NULL);
    free(path);
    CloseHandle(dh);
    if (fh != INVALID_HANDLE_VALUE) {
        CloseHandle(fh);
        return SECNET_ERR_EXISTS;
    }
    {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            st = SECNET_OK;
        } else {
            st = SECNET_ERR_IO;
        }
    }
    return st;
}

FILE *secnet_file_open_part_file(const char *dir, const char *part,
                                 int *out_resuming, uint64_t *out_offset) {
    HANDLE dh;
    HANDLE fh;
    wchar_t *path;
    wchar_t *dir_final;
    uint64_t size = 0;
    int fd;
    FILE *fp;

    dh = win_open_dir(dir);
    if (dh == INVALID_HANDLE_VALUE) {
        return NULL;
    }
    dir_final = win_final_path(dh);
    CloseHandle(dh);
    if (dir_final == NULL) {
        return NULL;
    }
    path = win_join_wide(dir, part);
    if (path == NULL) {
        free(dir_final);
        return NULL;
    }
    fh = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                     NULL, OPEN_ALWAYS,
                     FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                     NULL);
    free(path);
    if (fh == INVALID_HANDLE_VALUE) {
        free(dir_final);
        return NULL;
    }
    if (!win_is_regular_handle(fh, &size, NULL) ||
        !win_handle_contained(fh, dir_final)) {
        CloseHandle(fh);
        free(dir_final);
        return NULL;
    }
    free(dir_final);
    fd = _open_osfhandle((intptr_t)fh, _O_RDWR | _O_BINARY);
    if (fd < 0) {
        CloseHandle(fh);
        return NULL;
    }
    fp = _fdopen(fd, "r+b");
    if (fp == NULL) {
        _close(fd);
        return NULL;
    }
    if (out_resuming != NULL) {
        *out_resuming = size > 0;
    }
    if (out_offset != NULL) {
        *out_offset = size;
    }
    return fp;
}

secnet_status_t secnet_file_publish_part_file(const char *dir, const char *part,
                                              const char *name) {
    HANDLE dh;
    HANDLE fh;
    wchar_t *part_path;
    wchar_t *dest_path;
    wchar_t *dir_final;
    FILE_RENAME_INFO *ri = NULL;
    size_t dest_len;
    size_t ri_size;
    secnet_status_t st = SECNET_ERR_IO;

    dh = win_open_dir(dir);
    if (dh == INVALID_HANDLE_VALUE) {
        return SECNET_ERR_IO;
    }
    dir_final = win_final_path(dh);
    CloseHandle(dh);
    if (dir_final == NULL) {
        return SECNET_ERR_IO;
    }
    part_path = win_join_wide(dir, part);
    dest_path = win_join_wide(dir, name);
    if (part_path == NULL || dest_path == NULL) {
        free(part_path);
        free(dest_path);
        free(dir_final);
        return SECNET_ERR_NOMEM;
    }
    fh = CreateFileW(part_path, DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                     NULL, OPEN_EXISTING,
                     FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                     NULL);
    free(part_path);
    if (fh == INVALID_HANDLE_VALUE) {
        st = SECNET_ERR_IO;
        goto out;
    }
    if (!win_is_regular_handle(fh, NULL, NULL) ||
        !win_handle_contained(fh, dir_final)) {
        st = SECNET_ERR_IO;
        goto out;
    }
    dest_len = wcslen(dest_path);
    ri_size = sizeof(FILE_RENAME_INFO) + (dest_len + 1) * sizeof(wchar_t);
    ri = (FILE_RENAME_INFO *)calloc(1, ri_size);
    if (ri == NULL) {
        st = SECNET_ERR_NOMEM;
        goto out;
    }
    ri->ReplaceIfExists = FALSE;
    ri->RootDirectory = NULL;
    ri->FileNameLength = (DWORD)(dest_len * sizeof(wchar_t));
    memcpy(ri->FileName, dest_path, (dest_len + 1) * sizeof(wchar_t));
    if (!SetFileInformationByHandle(fh, FileRenameInfo, ri, (DWORD)ri_size)) {
        DWORD err = GetLastError();
        if (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS ||
            err == ERROR_ACCESS_DENIED) {
            st = SECNET_ERR_EXISTS;
        } else {
            st = SECNET_ERR_IO;
        }
        goto out;
    }
    st = SECNET_OK;
out:
    if (fh != INVALID_HANDLE_VALUE) {
        CloseHandle(fh);
    }
    free(ri);
    free(dest_path);
    free(dir_final);
    return st;
}

void secnet_file_remove_part_file(const char *dir, const char *part) {
    HANDLE dh;
    HANDLE fh;
    wchar_t *path;
    wchar_t *dir_final;

    dh = win_open_dir(dir);
    if (dh == INVALID_HANDLE_VALUE) {
        return;
    }
    dir_final = win_final_path(dh);
    CloseHandle(dh);
    if (dir_final == NULL) {
        return;
    }
    path = win_join_wide(dir, part);
    if (path == NULL) {
        free(dir_final);
        return;
    }
    fh = CreateFileW(path, DELETE | FILE_READ_ATTRIBUTES,
                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                     NULL, OPEN_EXISTING,
                     FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                     NULL);
    free(path);
    if (fh != INVALID_HANDLE_VALUE) {
        if (win_is_regular_handle(fh, NULL, NULL) &&
            win_handle_contained(fh, dir_final)) {
            FILE_DISPOSITION_INFO di;
            di.DeleteFile = TRUE;
            (void)SetFileInformationByHandle(fh, FileDispositionInfo, &di,
                                             sizeof(di));
        }
        CloseHandle(fh);
    }
    free(dir_final);
}
#endif

int secnet_file_path_is_dir(const char *path) {
#ifndef _WIN32
    struct stat st;
    if (path == NULL || stat(path, &st) != 0) {
        return 0;
    }
    return S_ISDIR(st.st_mode);
#else
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION info;
    int ok = 0;
    if (path == NULL) {
        return 0;
    }
    h = win_open_dir(path);
    if (h == INVALID_HANDLE_VALUE) {
        return 0;
    }
    if (GetFileInformationByHandle(h, &info) &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
        ok = 1;
    }
    CloseHandle(h);
    return ok;
#endif
}

#ifdef _WIN32
int secnet_file_path_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}
#endif

char *secnet_file_join_path(const char *dir, const char *name) {
    size_t dl = strlen(dir);
    size_t nl = strlen(name);
    char *out;
    int need_sep = dl > 0 && dir[dl - 1] != '/' && dir[dl - 1] != '\\';

    out = (char *)malloc(dl + (size_t)need_sep + nl + 1);
    if (out == NULL) {
        return NULL;
    }
    memcpy(out, dir, dl);
    if (need_sep) {
        out[dl] = '/';
    }
    memcpy(out + dl + need_sep, name, nl + 1);
    return out;
}

void secnet_file_report_progress(secnet_file_transfer_t *ft) {
    if (ft->progress_cb != NULL) {
        ft->in_callback++;
        ft->progress_cb(ft->user_data, ft->transferred, ft->total_size);
        ft->in_callback--;
    }
}

static secnet_status_t send_frame(secnet_connection_t *conn, uint8_t flags,
                                  const void *payload, uint32_t len,
                                  uint32_t timeout_ms) {
    size_t flen = 0;
    return secnet_connection_send_frame(conn, flags, payload, len, timeout_ms, &flen);
}

static secnet_status_t recv_frame(secnet_connection_t *conn, void *payload,
                                  uint32_t cap, uint8_t *out_flags,
                                  uint32_t *out_len, uint32_t timeout_ms) {
    secnet_frame_header_t hdr;
    secnet_status_t st;

    st = secnet_connection_recv_frame(conn, payload, cap, timeout_ms, &hdr, out_len);
    if (st != SECNET_OK) {
        return st;
    }
    *out_flags = hdr.flags;
    return SECNET_OK;
}

secnet_status_t secnet_file_send_error(secnet_connection_t *conn, secnet_status_t code,
                                  uint32_t timeout_ms) {
    uint8_t payload[4];
    secnet_file_put_u32(payload, (uint32_t)code);
    return send_frame(conn, XFER_FILE_ERR, payload, sizeof(payload), timeout_ms);
}

secnet_connection_t *secnet_file_conn(const secnet_file_transfer_t *ft) {
    if (ft->session == NULL || ft->session->peer == NULL) {
        return NULL;
    }
    return ft->session->peer->conn;
}

static secnet_status_t sender_run(secnet_file_transfer_t *ft) {
    secnet_connection_t *conn = secnet_file_conn(ft);
    FILE *fp = NULL;
    long long file_size;
    uint8_t name_len_bytes[2];
    uint8_t total_bytes[8];
    uint8_t *meta = NULL;
    size_t name_len;
    size_t meta_len;
    uint8_t *ctrl;
    uint8_t flags = 0;
    uint32_t len = 0;
    secnet_status_t st;
    uint64_t offset = 0;

    fp = fopen(ft->path, "rb");
    if (fp == NULL) {
        (void)secnet_file_send_error(conn, SECNET_ERR_IO, ft->timeout_ms);
        return SECNET_ERR_IO;
    }
    if (secnet_fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return SECNET_ERR_IO;
    }
    file_size = (long long)secnet_ftell(fp);
    if (file_size < 0 || (uint64_t)file_size > ft->max_size) {
        fclose(fp);
        (void)secnet_file_send_error(conn, SECNET_ERR_LIMIT, ft->timeout_ms);
        return SECNET_ERR_LIMIT;
    }
    ft->total_size = (uint64_t)file_size;
    if (secnet_fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return SECNET_ERR_IO;
    }

    /* Pre-pass: SHA-256 of full file content (independent of resume offset). */
    {
        secnet_sha256_t h;
        uint8_t *hb = (uint8_t *)malloc(ft->chunk_size);
        if (hb == NULL) {
            fclose(fp);
            return SECNET_ERR_NOMEM;
        }
        if (secnet_sha256_init(&h) != SECNET_OK) {
            free(hb);
            fclose(fp);
            return SECNET_ERR_INTERNAL;
        }
        for (;;) {
            size_t got = fread(hb, 1, ft->chunk_size, fp);
            if (got == 0) {
                if (ferror(fp)) {
                    free(hb);
                    secnet_sha256_free(&h);
                    fclose(fp);
                    return SECNET_ERR_IO;
                }
                break;
            }
            secnet_sha256_update(&h, hb, got);
        }
        free(hb);
        if (secnet_sha256_final_hex(&h, ft->sha256) != SECNET_OK) {
            fclose(fp);
            return SECNET_ERR_INTERNAL;
        }
        if (secnet_fseek(fp, 0, SEEK_SET) != 0) {
            fclose(fp);
            return SECNET_ERR_IO;
        }
    }

    name_len = strlen(ft->name);
    meta_len = 2 + 8 + name_len;
    meta = (uint8_t *)malloc(meta_len);
    if (meta == NULL) {
        fclose(fp);
        return SECNET_ERR_NOMEM;
    }
    secnet_file_put_u16(name_len_bytes, (uint16_t)name_len);
    secnet_file_put_u64(total_bytes, ft->total_size);
    memcpy(meta, name_len_bytes, 2);
    memcpy(meta + 2, total_bytes, 8);
    memcpy(meta + 10, ft->name, name_len);
    st = send_frame(conn, XFER_FILE_META, meta, (uint32_t)meta_len, ft->timeout_ms);
    free(meta);
    if (st != SECNET_OK) {
        fclose(fp);
        return st;
    }

    ctrl = (uint8_t *)malloc(8 + ft->chunk_size);
    if (ctrl == NULL) {
        fclose(fp);
        return SECNET_ERR_NOMEM;
    }

    st = recv_frame(conn, ctrl, 8, &flags, &len, ft->timeout_ms);
    if (st != SECNET_OK) {
        free(ctrl);
        fclose(fp);
        return st;
    }
    if (flags == XFER_FILE_ERR && len == 4) {
        st = (secnet_status_t)secnet_file_get_u32(ctrl);
        free(ctrl);
        fclose(fp);
        return st == SECNET_OK ? SECNET_ERR_IO : st;
    }
    if (flags != XFER_FILE_RESUME || len != 8) {
        free(ctrl);
        fclose(fp);
        return SECNET_ERR_INVALID_STATE;
    }
    offset = secnet_file_get_u64(ctrl);
    if (offset > ft->total_size) {
        free(ctrl);
        fclose(fp);
        return SECNET_ERR_INVALID_STATE;
    }
    if (secnet_fseek(fp, (long long)offset, SEEK_SET) != 0) {
        free(ctrl);
        fclose(fp);
        return SECNET_ERR_IO;
    }
    ft->transferred = offset;

    while (ft->transferred < ft->total_size) {
        uint64_t remaining = ft->total_size - ft->transferred;
        size_t want = remaining > ft->chunk_size ? ft->chunk_size : (size_t)remaining;
        size_t got;

        if (ft->cancelled) {
            free(ctrl);
            fclose(fp);
            return SECNET_ERR_CANCELLED;
        }
        got = fread(ctrl + 8, 1, want, fp);
        if (got == 0 || got != want) {
            free(ctrl);
            fclose(fp);
            return SECNET_ERR_IO;
        }
        secnet_file_put_u64(ctrl, ft->transferred);
        st = send_frame(conn, XFER_FILE_DATA, ctrl, (uint32_t)(got + 8), ft->timeout_ms);
        if (st != SECNET_OK) {
            free(ctrl);
            fclose(fp);
            return st;
        }
        ft->transferred += got;
        secnet_file_report_progress(ft);
        if (ft->cancelled) {
            free(ctrl);
            fclose(fp);
            return SECNET_ERR_CANCELLED;
        }
    }
    free(ctrl);
    fclose(fp);

    {
        uint8_t fin[8 + 32];
        uint8_t raw[32];
        secnet_file_put_u64(fin, ft->total_size);
        if (secnet_file_hex64_to_bytes(ft->sha256, raw) != 0) {
            return SECNET_ERR_INTERNAL;
        }
        memcpy(fin + 8, raw, 32);
        st = send_frame(conn, XFER_FILE_FIN, fin, sizeof(fin), ft->timeout_ms);
        if (st != SECNET_OK) {
            return st;
        }
    }

    {
        uint8_t ack[8];
        st = recv_frame(conn, ack, sizeof(ack), &flags, &len, ft->timeout_ms);
        if (st != SECNET_OK) {
            return st;
        }
        if (flags == XFER_FILE_ERR && len == 4) {
            secnet_status_t code = (secnet_status_t)secnet_file_get_u32(ack);
            return code == SECNET_OK ? SECNET_ERR_IO : code;
        }
        if (flags != XFER_FILE_FIN || len != 8) {
            return SECNET_ERR_INVALID_STATE;
        }
        if (secnet_file_get_u64(ack) != ft->total_size) {
            return SECNET_ERR_INVALID_STATE;
        }
    }
    ft->completed = 1;
    return SECNET_OK;
}

static secnet_status_t receiver_run(secnet_file_transfer_t *ft) {
    secnet_connection_t *conn = secnet_file_conn(ft);
    uint8_t *frame_buf;
    uint8_t flags = 0;
    uint32_t len = 0;
    secnet_status_t st;
    uint16_t name_len;
    uint64_t total_size;
    char *dest = NULL;
    char *temp = NULL;
    char part_name[SECNET_FILE_NAME_MAX + 8];
    FILE *fp = NULL;
    int resuming = 0;
    uint64_t offset = 0;
    secnet_sha256_t hasher;

    frame_buf = (uint8_t *)malloc(2 + 8 + SECNET_FILE_NAME_MAX);
    if (frame_buf == NULL) {
        return SECNET_ERR_NOMEM;
    }
    st = recv_frame(conn, frame_buf, 2 + 8 + SECNET_FILE_NAME_MAX,
                    &flags, &len, ft->timeout_ms);
    if (st != SECNET_OK) {
        free(frame_buf);
        return st;
    }
    if (flags == XFER_FILE_ERR && len == 4) {
        secnet_status_t code = (secnet_status_t)secnet_file_get_u32(frame_buf);
        free(frame_buf);
        return code == SECNET_OK ? SECNET_ERR_IO : code;
    }
    if (flags != XFER_FILE_META || len < 10) {
        secnet_file_send_error(conn, SECNET_ERR_INVALID_STATE, ft->timeout_ms);
        free(frame_buf);
        return SECNET_ERR_INVALID_STATE;
    }
    name_len = secnet_file_get_u16(frame_buf);
    total_size = secnet_file_get_u64(frame_buf + 2);
    if (name_len == 0 || (uint32_t)name_len + 10 != len ||
        !secnet_file_filename_safe((const char *)frame_buf + 10, name_len)) {
        secnet_file_send_error(conn, SECNET_ERR_INVALID_ARGUMENT, ft->timeout_ms);
        free(frame_buf);
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (total_size > ft->max_size) {
        secnet_file_send_error(conn, SECNET_ERR_LIMIT, ft->timeout_ms);
        free(frame_buf);
        return SECNET_ERR_LIMIT;
    }
    memcpy(ft->name, frame_buf + 10, name_len);
    ft->name[name_len] = '\0';
    ft->total_size = total_size;
    free(frame_buf);

    if (!secnet_file_path_is_dir(ft->path)) {
        secnet_file_send_error(conn, SECNET_ERR_INVALID_ARGUMENT, ft->timeout_ms);
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    dest = secnet_file_join_path(ft->path, ft->name);
    if (dest == NULL) {
        return SECNET_ERR_NOMEM;
    }
    temp = secnet_file_join_path(ft->path, ft->name);
    if (temp == NULL) {
        free(dest);
        return SECNET_ERR_NOMEM;
    }
    snprintf(part_name, sizeof(part_name), "%s.part", ft->name);
    {
        secnet_status_t dst = secnet_file_dest_absent(ft->path, ft->name);
        if (dst != SECNET_OK) {
            secnet_file_send_error(conn, dst, ft->timeout_ms);
            free(dest);
            free(temp);
            return dst;
        }
        fp = secnet_file_open_part_file(ft->path, part_name, &resuming, &offset);
        if (fp == NULL) {
            secnet_file_send_error(conn, SECNET_ERR_IO, ft->timeout_ms);
            free(dest);
            free(temp);
            return SECNET_ERR_IO;
        }
        if (offset > total_size) {
            fclose(fp);
            secnet_file_remove_part_file(ft->path, part_name);
            secnet_file_send_error(conn, SECNET_ERR_INVALID_STATE, ft->timeout_ms);
            free(dest);
            free(temp);
            return SECNET_ERR_INVALID_STATE;
        }
    }
    if (resuming) {
        if (secnet_fseek(fp, (long long)offset, SEEK_SET) != 0) {
            fclose(fp);
            secnet_file_send_error(conn, SECNET_ERR_IO, ft->timeout_ms);
            free(dest);
            free(temp);
            return SECNET_ERR_IO;
        }
    }
    if (secnet_sha256_init(&hasher) != SECNET_OK) {
        fclose(fp);
        secnet_file_send_error(conn, SECNET_ERR_INTERNAL, ft->timeout_ms);
        free(dest);
        free(temp);
        return SECNET_ERR_INTERNAL;
    }
    if (resuming && offset > 0) {
        uint8_t *hb = (uint8_t *)malloc(ft->chunk_size);
        uint64_t left = offset;
        if (hb == NULL) {
            secnet_sha256_free(&hasher);
            fclose(fp);
            free(dest);
            free(temp);
            return SECNET_ERR_NOMEM;
        }
        if (secnet_fseek(fp, 0, SEEK_SET) != 0) {
            free(hb);
            secnet_sha256_free(&hasher);
            fclose(fp);
            free(dest);
            free(temp);
            return SECNET_ERR_IO;
        }
        while (left > 0) {
            size_t want = left > ft->chunk_size ? ft->chunk_size : (size_t)left;
            size_t got = fread(hb, 1, want, fp);
            if (got != want) {
                free(hb);
                secnet_sha256_free(&hasher);
                fclose(fp);
                free(dest);
                free(temp);
                return SECNET_ERR_IO;
            }
            secnet_sha256_update(&hasher, hb, got);
            left -= got;
        }
        free(hb);
        if (secnet_fseek(fp, (long long)offset, SEEK_SET) != 0) {
            secnet_sha256_free(&hasher);
            fclose(fp);
            free(dest);
            free(temp);
            return SECNET_ERR_IO;
        }
    }
    ft->transferred = offset;
    {
        uint8_t resume[8];
        secnet_file_put_u64(resume, offset);
        st = send_frame(conn, XFER_FILE_RESUME, resume, sizeof(resume), ft->timeout_ms);
        if (st != SECNET_OK) {
            fclose(fp);
            free(dest);
            free(temp);
            return st;
        }
    }
    secnet_file_report_progress(ft);

    frame_buf = (uint8_t *)malloc(ft->chunk_size + 8);
    if (frame_buf == NULL) {
        fclose(fp);
        free(dest);
        free(temp);
        return SECNET_ERR_NOMEM;
    }

    for (;;) {
        uint64_t chunk_off;
        size_t data_len;

        if (ft->cancelled) {
            secnet_sha256_free(&hasher);
            fclose(fp);
            free(frame_buf);
            free(dest);
            free(temp);
            return SECNET_ERR_CANCELLED;
        }
        st = recv_frame(conn, frame_buf, ft->chunk_size + 8, &flags, &len,
                        ft->timeout_ms);
        if (st != SECNET_OK) {
            secnet_file_send_error(conn, st, ft->timeout_ms);
            secnet_sha256_free(&hasher);
            fclose(fp);
            free(frame_buf);
            free(dest);
            free(temp);
            return st;
        }
        if (flags == XFER_FILE_ERR && len == 4) {
            secnet_status_t code = (secnet_status_t)secnet_file_get_u32(frame_buf);
            secnet_sha256_free(&hasher);
            fclose(fp);
            free(frame_buf);
            free(dest);
            free(temp);
            return code == SECNET_OK ? SECNET_ERR_IO : code;
        }
        if (flags == XFER_FILE_FIN && len == 8 + 32) {
            uint64_t fin_total = secnet_file_get_u64(frame_buf);
            char fin_hex[65];
            char got_hex[65];
            if (fin_total != ft->total_size || ft->transferred != ft->total_size) {
                secnet_file_send_error(conn, SECNET_ERR_INVALID_STATE, ft->timeout_ms);
                secnet_sha256_free(&hasher);
                fclose(fp);
                free(frame_buf);
                free(dest);
                free(temp);
                return SECNET_ERR_INVALID_STATE;
            }
            {
                size_t i;
                for (i = 0; i < 32; i++) {
                    snprintf(fin_hex + i * 2, 3, "%02x", frame_buf[8 + i]);
                }
                fin_hex[64] = '\0';
            }
            if (secnet_sha256_final_hex(&hasher, got_hex) != SECNET_OK) {
                secnet_file_send_error(conn, SECNET_ERR_INTERNAL, ft->timeout_ms);
                fclose(fp);
                free(frame_buf);
                free(dest);
                free(temp);
                return SECNET_ERR_INTERNAL;
            }
            if (strcmp(fin_hex, got_hex) != 0 ||
                (ft->expected_sha256[0] != '\0' &&
                 strcmp(fin_hex, ft->expected_sha256) != 0)) {
                secnet_file_send_error(conn, SECNET_ERR_INTEGRITY, ft->timeout_ms);
                fclose(fp);
                secnet_file_remove_part_file(ft->path, part_name); /* corrupt .part must not be resumed */
                free(frame_buf);
                free(dest);
                free(temp);
                return SECNET_ERR_INTEGRITY;
            }
            memcpy(ft->sha256, fin_hex, sizeof(ft->sha256));
            break;
        }
        if (flags == XFER_FILE_FIN) {
            secnet_file_send_error(conn, SECNET_ERR_INVALID_STATE, ft->timeout_ms);
            secnet_sha256_free(&hasher);
            fclose(fp);
            free(frame_buf);
            free(dest);
            free(temp);
            return SECNET_ERR_INVALID_STATE;
        }
        if (flags != XFER_FILE_DATA || len < 8) {
            secnet_file_send_error(conn, SECNET_ERR_INVALID_STATE, ft->timeout_ms);
            secnet_sha256_free(&hasher);
            fclose(fp);
            free(frame_buf);
            free(dest);
            free(temp);
            return SECNET_ERR_INVALID_STATE;
        }
        chunk_off = secnet_file_get_u64(frame_buf);
        data_len = (size_t)len - 8;
        if (chunk_off <= ft->transferred &&
            data_len <= ft->transferred - chunk_off) {
            continue;
        }
        if (chunk_off != ft->transferred) {
            secnet_file_send_error(conn, SECNET_ERR_INVALID_STATE, ft->timeout_ms);
            secnet_sha256_free(&hasher);
            fclose(fp);
            free(frame_buf);
            free(dest);
            free(temp);
            return SECNET_ERR_INVALID_STATE;
        }
        if (ft->transferred > ft->total_size ||
            data_len > ft->total_size - ft->transferred) {
            secnet_file_send_error(conn, SECNET_ERR_LIMIT, ft->timeout_ms);
            secnet_sha256_free(&hasher);
            fclose(fp);
            free(frame_buf);
            free(dest);
            free(temp);
            return SECNET_ERR_LIMIT;
        }
        if (data_len > 0 && fwrite(frame_buf + 8, 1, data_len, fp) != data_len) {
            secnet_file_send_error(conn, SECNET_ERR_IO, ft->timeout_ms);
            secnet_sha256_free(&hasher);
            fclose(fp);
            free(frame_buf);
            free(dest);
            free(temp);
            return SECNET_ERR_IO;
        }
        if (data_len > 0) {
            secnet_sha256_update(&hasher, frame_buf + 8, data_len);
        }
        ft->transferred += data_len;
        secnet_file_report_progress(ft);
    }
    free(frame_buf);
    if (fflush(fp) != 0) {
        fclose(fp);
        secnet_file_send_error(conn, SECNET_ERR_IO, ft->timeout_ms);
        free(dest);
        free(temp);
        return SECNET_ERR_IO;
    }
    fclose(fp);
    {
        secnet_status_t pst = secnet_file_publish_part_file(ft->path, part_name, ft->name);
        if (pst != SECNET_OK) {
            secnet_file_remove_part_file(ft->path, part_name);
            secnet_file_send_error(conn, pst, ft->timeout_ms);
            free(dest);
            free(temp);
            return pst;
        }
    }
    free(temp);
    free(dest);

    {
        uint8_t fin[8];
        secnet_file_put_u64(fin, ft->total_size);
        st = send_frame(conn, XFER_FILE_FIN, fin, sizeof(fin), ft->timeout_ms);
        if (st != SECNET_OK) {
            return st;
        }
    }
    ft->completed = 1;
    return SECNET_OK;
}

void secnet_file_config_init(secnet_file_config_t *config) {
    if (config == NULL) {
        return;
    }
    memset(config, 0, sizeof(*config));
    config->struct_size = sizeof(*config);
    config->abi_version = SECNET_ABI_VERSION;
    config->max_size = SECNET_FILE_DEFAULT_MAX_SIZE;
    config->chunk_size = SECNET_FILE_DEFAULT_CHUNK;
    config->timeout_ms = 5000;
}

secnet_status_t secnet_file_create(secnet_context_t *ctx,
                                   secnet_session_t *session,
                                   const secnet_file_config_t *config,
                                   secnet_file_transfer_t **out) {
    secnet_file_transfer_t *ft;
    const char *base;
    size_t base_len;

    if (ctx == NULL || ctx->magic != SECNET_CONTEXT_MAGIC ||
        session == NULL || session->magic != SECNET_SESSION_MAGIC ||
        config == NULL || out == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->struct_size != sizeof(*config) ||
        config->abi_version != SECNET_ABI_VERSION) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ctx->state != SECNET_STATE_RUNNING ||
        session->state != SECNET_SESSION_ESTABLISHED) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (secnet_session_is_busy(session)) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (config->role != SECNET_FILE_SENDER && config->role != SECNET_FILE_RECEIVER) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->path == NULL || config->path[0] == '\0') {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->chunk_size == 0 || config->chunk_size > SECNET_FILE_MAX_CHUNK) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->max_size == 0) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (config->role == SECNET_FILE_SENDER) {
        base = path_basename(config->path);
        base_len = strlen(base);
        if (!secnet_file_filename_safe(base, base_len)) {
            return SECNET_ERR_INVALID_ARGUMENT;
        }
    }
    ft = (secnet_file_transfer_t *)calloc(1, sizeof(*ft));
    if (ft == NULL) {
        return SECNET_ERR_NOMEM;
    }
    ft->magic = SECNET_FILE_MAGIC;
    ft->ctx = ctx;
    ft->session = session;
    ft->role = config->role;
    ft->path = (char *)malloc(strlen(config->path) + 1);
    if (ft->path == NULL) {
        free(ft);
        return SECNET_ERR_NOMEM;
    }
    strcpy(ft->path, config->path);
    if (config->role == SECNET_FILE_SENDER) {
        base = path_basename(ft->path);
        snprintf(ft->name, sizeof(ft->name), "%s", base);
    }
    ft->max_size = config->max_size;
    ft->chunk_size = config->chunk_size;
    ft->timeout_ms = config->timeout_ms == 0 ? 5000 : config->timeout_ms;
    if (config->expected_sha256 != NULL) {
        char tmp[65];
        if (strlen(config->expected_sha256) != 64) {
            free(ft->path);
            free(ft);
            return SECNET_ERR_INVALID_ARGUMENT;
        }
        {
            size_t i;
            for (i = 0; i < 64; i++) {
                char c = config->expected_sha256[i];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                    free(ft->path);
                    free(ft);
                    return SECNET_ERR_INVALID_ARGUMENT;
                }
                tmp[i] = c;
            }
            tmp[64] = '\0';
        }
        memcpy(ft->expected_sha256, tmp, sizeof(ft->expected_sha256));
    }
    ft->progress_cb = config->progress_cb;
    ft->user_data = config->user_data;
    secnet_file_register(ctx, ft);
    *out = ft;
    return SECNET_OK;
}

secnet_status_t secnet_file_run(secnet_file_transfer_t *ft) {
    secnet_connection_t *conn;
    secnet_status_t st;

    if (ft == NULL || ft->magic != SECNET_FILE_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ft->completed || ft->failed || ft->cancelled) {
        return SECNET_ERR_INVALID_STATE;
    }
    conn = secnet_file_conn(ft);
    if (conn == NULL || conn->magic != SECNET_CONN_MAGIC ||
        ft->session->state != SECNET_SESSION_ESTABLISHED) {
        ft->failed = 1;
        return SECNET_ERR_INVALID_STATE;
    }
    if (ft->role == SECNET_FILE_SENDER) {
        st = sender_run(ft);
    } else {
        st = receiver_run(ft);
    }
    if (st != SECNET_OK) {
        if (st == SECNET_ERR_CANCELLED) {
            ft->cancelled = 1;
        } else {
            ft->failed = 1;
        }
    }
    return st;
}

secnet_status_t secnet_file_cancel(secnet_file_transfer_t *ft) {
    if (ft == NULL || ft->magic != SECNET_FILE_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ft->completed || ft->failed) {
        return SECNET_ERR_INVALID_STATE;
    }
    if (ft->cancelled) {
        return SECNET_OK;
    }
    ft->cancelled = 1;
    return SECNET_OK;
}

secnet_status_t secnet_file_get_info(const secnet_file_transfer_t *ft,
                                     secnet_file_info_t *out_info) {
    if (ft == NULL || ft->magic != SECNET_FILE_MAGIC || out_info == NULL) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    memset(out_info, 0, sizeof(*out_info));
    snprintf(out_info->name, sizeof(out_info->name), "%s", ft->name);
    out_info->role = ft->role;
    out_info->transferred = ft->transferred;
    out_info->total_size = ft->total_size;
    out_info->completed = ft->completed;
    out_info->cancelled = ft->cancelled;
    snprintf(out_info->sha256, sizeof(out_info->sha256), "%s", ft->sha256);
    return SECNET_OK;
}

secnet_status_t secnet_file_destroy(secnet_file_transfer_t *ft) {
    if (ft == NULL || ft->magic != SECNET_FILE_MAGIC) {
        return SECNET_ERR_INVALID_ARGUMENT;
    }
    if (ft->in_callback > 0) {
        return SECNET_ERR_INVALID_STATE;
    }
    secnet_file_unregister(ft);
    if (ft->async != NULL) {
        secnet_file_async_free(ft);
    }
    ft->magic = 0;
    free(ft->path);
    free(ft);
    return SECNET_OK;
}
