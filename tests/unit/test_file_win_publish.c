#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include "secnet/secnet.h"
#include <windows.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Internal helpers implemented in src/core/file.c (static library exports). */
int secnet_file_filename_safe(const char *name, size_t len);
int secnet_file_path_is_dir(const char *path);
secnet_status_t secnet_file_dest_absent(const char *dir, const char *name);
FILE *secnet_file_open_part_file(const char *dir, const char *part,
                                 int *out_resuming, uint64_t *out_offset);
secnet_status_t secnet_file_publish_part_file(const char *dir, const char *part,
                                              const char *name);
void secnet_file_remove_part_file(const char *dir, const char *part);

static void make_dir(const char *path) {
    assert(CreateDirectoryA(path, NULL) != 0 || GetLastError() == ERROR_ALREADY_EXISTS);
}

static void write_file(const char *path, const char *data) {
    FILE *f = fopen(path, "wb");
    assert(f != NULL);
    assert(fwrite(data, 1, strlen(data), f) == strlen(data));
    fclose(f);
}

static int exists(const char *path) {
    return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
}

static void test_helpers(const char *root) {
    char part[600], dest[600];
    int resuming = -1;
    uint64_t offset = 999;
    FILE *fp;

    /* Safe name validation: traversal and separators rejected. */
    assert(secnet_file_filename_safe("ok.bin", 6) == 1);
    assert(secnet_file_filename_safe("..", 2) == 0);
    assert(secnet_file_filename_safe("a/b", 3) == 0);
    assert(secnet_file_filename_safe("a\\b", 3) == 0);

    snprintf(part, sizeof(part), "%s\\ok.bin.part", root);
    snprintf(dest, sizeof(dest), "%s\\ok.bin", root);

    assert(secnet_file_dest_absent(root, "ok.bin") == SECNET_OK);
    assert(secnet_file_path_is_dir(root) == 1);

    fp = secnet_file_open_part_file(root, "ok.bin.part", &resuming, &offset);
    assert(fp != NULL && resuming == 0 && offset == 0);
    assert(fwrite("hello", 1, 5, fp) == 5);
    assert(fclose(fp) == 0);

    fp = secnet_file_open_part_file(root, "ok.bin.part", &resuming, &offset);
    assert(fp != NULL && resuming == 1 && offset == 5);
    assert(fclose(fp) == 0);

    assert(secnet_file_publish_part_file(root, "ok.bin.part", "ok.bin") == SECNET_OK);
    assert(exists(dest));
    assert(!exists(part));
    assert(secnet_file_dest_absent(root, "ok.bin") == SECNET_ERR_EXISTS);

    /* Publishing over an existing destination refuses (no overwrite). */
    write_file(part, "second");
    assert(secnet_file_publish_part_file(root, "ok.bin.part", "ok.bin") ==
           SECNET_ERR_EXISTS);
    assert(exists(part));
    {
        FILE *f = fopen(dest, "rb");
        char buf[16] = {0};
        assert(f != NULL);
        assert(fread(buf, 1, 5, f) == 5);
        assert(strcmp(buf, "hello") == 0);
        fclose(f);
    }
    secnet_file_remove_part_file(root, "ok.bin.part");
    assert(!exists(part));

    /* Destination is a directory -> publish must not replace it. */
    {
        char subdir[600];
        snprintf(subdir, sizeof(subdir), "%s\\adir", root);
        make_dir(subdir);
        write_file(part, "x");
        assert(secnet_file_publish_part_file(root, "ok.bin.part", "adir") != SECNET_OK);
        assert(secnet_file_path_is_dir(subdir) == 1);
        secnet_file_remove_part_file(root, "ok.bin.part");
    }

    /* Junction directory rejected by path_is_dir and never traversed. */
    {
        char jpath[600], cmd[1400], inside[700];
        snprintf(jpath, sizeof(jpath), "%s\\jdir", root);
        snprintf(inside, sizeof(inside), "%s\\inner", root);
        make_dir(inside);
        snprintf(cmd, sizeof(cmd), "cmd /c mklink /J \"%s\" \"%s\" >nul 2>&1",
                 jpath, inside);
        if (system(cmd) == 0 && exists(jpath)) {
            assert(secnet_file_path_is_dir(jpath) == 0);
            assert(secnet_file_dest_absent(jpath, "x") != SECNET_OK);
            assert(secnet_file_open_part_file(jpath, "x.part", NULL, NULL) == NULL);
            snprintf(cmd, sizeof(cmd), "cmd /c rmdir \"%s\" >nul 2>&1", jpath);
            (void)system(cmd);
        }
    }

    /* Symbolic-link .part rejected (only creatable with privilege). */
    {
        char linkp[600], victim[600], symdest[600];
        snprintf(victim, sizeof(victim), "%s\\victim.txt", root);
        snprintf(linkp, sizeof(linkp), "%s\\sym.bin.part", root);
        snprintf(symdest, sizeof(symdest), "%s\\sym.bin", root);
        write_file(victim, "keep");
        if (CreateSymbolicLinkA(linkp, victim, 0)) {
            DWORD attr = GetFileAttributesA(linkp);
            if (attr != INVALID_FILE_ATTRIBUTES &&
                (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                assert(secnet_file_open_part_file(root, "sym.bin.part", NULL, NULL) == NULL);
                assert(secnet_file_publish_part_file(root, "sym.bin.part", "sym.bin") != SECNET_OK);
                assert(!exists(symdest));
                assert(exists(victim));
            } else if (attr == INVALID_FILE_ATTRIBUTES) {
                /* Environment (e.g. Wine) hides symlink attributes; native
                 * Windows exposes FILE_ATTRIBUTE_REPARSE_POINT here. */
                printf("note: symlink attributes unavailable in this environment; skipped\n");
            }
            DeleteFileA(linkp);
        }
        DeleteFileA(victim);
    }
}

int main(void) {
    char root[600];
    char tmp[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(tmp), tmp);
    assert(n > 0 && n < sizeof(tmp));
    snprintf(root, sizeof(root), "%s\\secnet_winpub_%lu_%lu", tmp,
             (unsigned long)GetCurrentProcessId(),
             (unsigned long)GetTickCount());
    {
        char cmd[1400];
        snprintf(cmd, sizeof(cmd), "cmd /c rmdir /s /q \"%s\" >nul 2>&1", root);
        (void)system(cmd);
    }
    make_dir(root);
    test_helpers(root);
    {
        char cmd[1400];
        snprintf(cmd, sizeof(cmd), "cmd /c rmdir /s /q \"%s\" >nul 2>&1", root);
        (void)system(cmd);
    }
    printf("Windows file publication security OK\n");
    return 0;
}
#else
int main(void) { return 0; }
#endif
