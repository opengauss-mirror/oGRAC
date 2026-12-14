/*
 * Copyright (c) 2026 Huawei Technologies Co., Ltd.
 * oGRAC is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 * -------------------------------------------------------------------------
 *
 * test_redo_mailbox.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_redo_mailbox.c
 *
 * -------------------------------------------------------------------------
 */
#include "redo_mailbox.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct test_store {
    int handles[2];
    int fail_mirror;
    size_t torn_bytes;
    uint32_t unreadable_mask;
} test_store_t;

static int test_read(void *context, uint32_t mirror, uint64_t offset, void *buffer, size_t size)
{
    test_store_t *store = context;
    if (store->unreadable_mask & (1U << mirror)) {
        return -1;
    }
    return pread(store->handles[mirror], buffer, size, (off_t)offset) == (ssize_t)size ? 0 : -1;
}

static int test_write(void *context, uint32_t mirror, uint64_t offset, const void *buffer, size_t size)
{
    test_store_t *store = context;
    if (store->fail_mirror == (int)mirror) {
        if (store->torn_bytes != 0) {
            assert(pwrite(store->handles[mirror], buffer, store->torn_bytes, (off_t)offset) ==
                (ssize_t)store->torn_bytes);
        }
        return -1;
    }
    return pwrite(store->handles[mirror], buffer, size, (off_t)offset) == (ssize_t)size ? 0 : -1;
}

static int test_sync(void *context, uint32_t mirror)
{
    test_store_t *store = context;
    return fdatasync(store->handles[mirror]);
}

static redo_mb_io_t test_io(test_store_t *store)
{
    redo_mb_io_t io = {store, 2, test_read, test_write, test_sync};
    return io;
}

static redo_mb_snapshot_t test_snapshot(uint32_t node)
{
    redo_mb_snapshot_t snapshot;
    memset(&snapshot, 0, sizeof(snapshot));
    snapshot.identity.dbid = 17;
    snapshot.identity.node_id = node;
    snapshot.identity.history = 71;
    snapshot.identity.configuration = 81;
    snapshot.owner_epoch = 3;
    snapshot.flags = REDO_MB_INITIALIZED;
    snapshot.file_hwm = 2;
    snapshot.current_file = 0;
    snapshot.active_file = 0;
    snapshot.receive_end.rst_id = 1;
    snapshot.receive_end.asn = 3;
    snapshot.receive_end.block_id = 1;
    snapshot.files[0].rst_id = 1;
    snapshot.files[0].asn = 3;
    snapshot.files[0].valid_begin = 1;
    snapshot.files[0].committed_end = 1;
    snapshot.files[0].flags = REDO_MB_FILE_READY | REDO_MB_FILE_EMPTY;
    snapshot.files[1].flags = REDO_MB_FILE_EMPTY;
    return snapshot;
}

static void test_set_end(redo_mb_snapshot_t *snapshot, uint64_t lfn)
{
    snapshot->receive_end.lfn = lfn;
    snapshot->receive_end.lsn = lfn * 19;
    snapshot->receive_end.block_id = (uint32_t)lfn + 1;
    snapshot->files[0].committed_end = snapshot->receive_end.block_id;
    snapshot->files[0].last_lfn = lfn;
    snapshot->files[0].flags = REDO_MB_FILE_READY;
}

static void test_codec(void)
{
    redo_mb_snapshot_t snapshot = test_snapshot(3);
    snapshot.sequence = 1;
    test_set_end(&snapshot, 77);
    snapshot.receive_end.rst_id = REDO_MB_RST_MAX;
    snapshot.receive_end.lfn = REDO_MB_LFN_MAX;
    snapshot.receive_end.lsn = UINT64_MAX;
    unsigned char bank[REDO_MB_BANK_SIZE];
    assert(redo_mb_encode(&snapshot, bank) == REDO_MB_OK);
    /* Check the fixed 24-byte point encoding independently of the decoder. */
    const unsigned char encoded_point[] = {
        3, 0, 0, 0, 78, 0, 0, 0,
        255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 255, 255
    };
    assert(sizeof(log_point_t) == sizeof(encoded_point));
    assert(memcmp(bank + 128, encoded_point, sizeof(encoded_point)) == 0);
    redo_mb_snapshot_t decoded;
    assert(redo_mb_decode(bank, &decoded) == REDO_MB_OK);
    assert(decoded.identity.dbid == snapshot.identity.dbid);
    assert(decoded.identity.node_id == snapshot.identity.node_id);
    assert(decoded.receive_end.rst_id == REDO_MB_RST_MAX);
    assert(decoded.receive_end.lfn == REDO_MB_LFN_MAX);
    assert(decoded.receive_end.lsn == UINT64_MAX);
    assert(decoded.files[0].last_lfn == 77);
    for (size_t offset = 0; offset < sizeof(bank); offset += 127) {
        bank[offset] ^= 1;
        assert(redo_mb_decode(bank, &decoded) == REDO_MB_CORRUPT);
        bank[offset] ^= 1;
    }
    snapshot.files[0].rst_id = REDO_MB_RST_MAX + 1;
    assert(redo_mb_encode(&snapshot, bank) == REDO_MB_INVALID);
    snapshot.files[0].rst_id = 1;
    snapshot.files[0].last_lfn = REDO_MB_LFN_MAX + 1;
    assert(redo_mb_encode(&snapshot, bank) == REDO_MB_INVALID);
    assert(redo_mb_page_id(REDO_MB_SOURCE_COUNT) == UINT32_MAX);
    assert(redo_mb_page_id(0) != 0);
}

static void test_mirrors(test_store_t *store)
{
    redo_mb_io_t io = test_io(store);
    redo_mb_snapshot_t snapshot = test_snapshot(1);
    redo_mb_snapshot_t loaded;
    assert(redo_mb_read(&io, &snapshot.identity, &loaded) == REDO_MB_EMPTY);
    assert(redo_mb_publish(&io, &snapshot) == REDO_MB_OK);
    assert(snapshot.sequence == 1);
    test_set_end(&snapshot, 10);
    assert(redo_mb_publish(&io, &snapshot) == REDO_MB_OK);
    test_set_end(&snapshot, 20);
    store->fail_mirror = 1;
    store->torn_bytes = 64;
    assert(redo_mb_publish(&io, &snapshot) == REDO_MB_IO_ERROR);
    assert(snapshot.sequence == 2);
    assert(redo_mb_read(&io, &snapshot.identity, &loaded) == REDO_MB_OK);
    assert(loaded.receive_end.lfn == 10);
    store->fail_mirror = -1;
    assert(redo_mb_publish(&io, &snapshot) == REDO_MB_OK);
    assert(redo_mb_read(&io, &snapshot.identity, &loaded) == REDO_MB_OK);
    assert(loaded.receive_end.lfn == 20);
    redo_mb_snapshot_t stale = loaded;
    stale.sequence--;
    assert(redo_mb_publish(&io, &stale) == REDO_MB_CONFLICT);
    stale = loaded;
    stale.owner_epoch--;
    assert(redo_mb_publish(&io, &stale) == REDO_MB_CONFLICT);
    stale = loaded;
    stale.receive_end.lfn--;
    assert(redo_mb_publish(&io, &stale) == REDO_MB_CONFLICT);
    stale = loaded;
    stale.flags |= REDO_MB_FINAL;
    stale.final_point = stale.receive_end;
    assert(redo_mb_publish(&io, &stale) == REDO_MB_OK);
    stale.flags &= ~REDO_MB_FINAL;
    assert(redo_mb_publish(&io, &stale) == REDO_MB_CONFLICT);
    redo_mb_identity_t wrong = snapshot.identity;
    wrong.dbid++;
    assert(redo_mb_read(&io, &wrong, &loaded) == REDO_MB_IDENTITY);
    assert(redo_mb_recover(&io, &wrong, &loaded) == REDO_MB_IDENTITY);
    wrong = snapshot.identity;
    wrong.history++;
    assert(redo_mb_read(&io, &wrong, &loaded) == REDO_MB_IDENTITY);

    snapshot = test_snapshot(5);
    assert(redo_mb_publish(&io, &snapshot) == REDO_MB_OK);
    test_set_end(&snapshot, 30);
    store->fail_mirror = 1;
    store->torn_bytes = 64;
    assert(redo_mb_publish(&io, &snapshot) == REDO_MB_IO_ERROR);
    assert(redo_mb_read(&io, &snapshot.identity, &loaded) == REDO_MB_OK && loaded.receive_end.lfn == 0);
    store->fail_mirror = -1;
    store->unreadable_mask = 2;
    assert(redo_mb_recover(&io, &snapshot.identity, &loaded) == REDO_MB_IO_ERROR);
    store->unreadable_mask = 0;
    assert(redo_mb_recover(&io, &snapshot.identity, &loaded) == REDO_MB_OK);
    assert(loaded.sequence == 2 && loaded.receive_end.lfn == 30);
    assert(redo_mb_read(&io, &snapshot.identity, &snapshot) == REDO_MB_OK && snapshot.sequence == 2);
    snapshot.owner_epoch++;
    assert(redo_mb_publish(&io, &snapshot) == REDO_MB_OK);
    assert(redo_mb_recover(&io, &wrong, &loaded) == REDO_MB_IDENTITY);
    snapshot = test_snapshot(6);
    store->fail_mirror = 1;
    store->torn_bytes = 64;
    assert(redo_mb_publish(&io, &snapshot) == REDO_MB_IO_ERROR);
    assert(redo_mb_read(&io, &snapshot.identity, &loaded) == REDO_MB_AGAIN);
    store->fail_mirror = -1;
    assert(redo_mb_recover(&io, &snapshot.identity, &loaded) == REDO_MB_OK && loaded.sequence == 1);
}

static void test_reuse(test_store_t *store)
{
    redo_mb_io_t io = test_io(store);
    redo_mb_snapshot_t snapshot = test_snapshot(2);
    test_set_end(&snapshot, 220);
    snapshot.active_file = 1;
    snapshot.files[1] = snapshot.files[0];
    snapshot.files[1].asn = 2;
    snapshot.files[1].committed_end = 50;
    snapshot.files[1].last_lfn = 200;
    snapshot.files[1].flags |= REDO_MB_FILE_SEALED;
    assert(redo_mb_publish(&io, &snapshot) == REDO_MB_OK);
    redo_mb_file_t replacement = {1, 4, REDO_MB_FILE_READY | REDO_MB_FILE_EMPTY, 1, 1, 0};
    log_point_t checkpoint = {.asn = 2, .block_id = 50, .rst_id = 1, .lfn = 180, .lsn = 900};
    unsigned char head[REDO_MB_HEAD_SIZE];
    memset(head, 45, sizeof(head));
    assert(redo_mb_prepare_reuse(&snapshot, 1, &replacement, head, &checkpoint, 12) == REDO_MB_AGAIN);
    checkpoint.lfn = 200;
    checkpoint.block_id = 49;
    assert(redo_mb_prepare_reuse(&snapshot, 1, &replacement, head, &checkpoint, 12) == REDO_MB_AGAIN);
    checkpoint.block_id = 50;
    /* An EOF checkpoint still needs this ASN to resume recovery after restart. */
    assert(redo_mb_prepare_reuse(&snapshot, 1, &replacement, head, &checkpoint, 12) == REDO_MB_AGAIN);
    assert(!snapshot.reuse.prepared);
    assert(snapshot.files[1].flags & REDO_MB_FILE_READY);
    assert(snapshot.files[1].asn == 2);
    redo_mb_snapshot_t retained;
    assert(redo_mb_read(&io, &snapshot.identity, &retained) == REDO_MB_OK);
    assert(retained.files[1].asn == 2 && !retained.reuse.prepared);
    snapshot = retained;
    /* Crossing the ASN boundary permits reuse without requiring a higher LFN. */
    checkpoint.asn = 3;
    checkpoint.block_id = 1;
    checkpoint.lfn = 199;
    assert(redo_mb_prepare_reuse(&snapshot, 1, &replacement, head, &checkpoint, 12) == REDO_MB_AGAIN);
    checkpoint.lfn = 200;
    assert(redo_mb_prepare_reuse(&snapshot, 1, &replacement, head, &checkpoint, 12) == REDO_MB_OK);
    assert(!(snapshot.files[1].flags & REDO_MB_FILE_READY));
    assert(redo_mb_publish(&io, &snapshot) == REDO_MB_OK);
    redo_mb_snapshot_t restarted;
    assert(redo_mb_read(&io, &snapshot.identity, &restarted) == REDO_MB_OK);
    assert(restarted.reuse.prepared && restarted.reuse.operation_id == 12);
    assert(redo_mb_commit_reuse(&restarted) == REDO_MB_OK);
    assert(restarted.current_file == 1 && restarted.active_file == 0);
    assert(restarted.files[1].asn == 4 && restarted.receive_end.lfn == 220);
    assert(memcmp(restarted.current_head, head, sizeof(head)) == 0);
    assert(redo_mb_publish(&io, &restarted) == REDO_MB_OK);
    assert(redo_mb_commit_reuse(&restarted) == REDO_MB_INVALID);
    snapshot = test_snapshot(9);
    snapshot.files[1].flags = 0;
    assert(redo_mb_prepare_reuse(&snapshot, 1, &replacement, head, &checkpoint, 12) == REDO_MB_AGAIN);

    /* Explicit sender rewind may rebuild a future file slot below durable receive_end. */
    snapshot = test_snapshot(10);
    snapshot.sequence = 1;
    test_set_end(&snapshot, 300);
    snapshot.active_file = 1;
    snapshot.files[1] = snapshot.files[0];
    snapshot.files[1].asn = 2;
    snapshot.files[1].committed_end = 80;
    snapshot.files[1].last_lfn = 300;
    snapshot.files[1].flags |= REDO_MB_FILE_SEALED;
    checkpoint.asn = 2;
    checkpoint.block_id = 50;
    checkpoint.lfn = 180;
    assert(redo_mb_prepare_reuse(&snapshot, 1, &replacement, head, &checkpoint, 12) == REDO_MB_AGAIN);
    assert(redo_mb_prepare_rewind(&snapshot, 1, &replacement, head, &checkpoint, 12) == REDO_MB_OK);
    assert(snapshot.receive_end.lfn == 300);
    assert(redo_mb_commit_reuse(&snapshot) == REDO_MB_OK);
    assert(snapshot.current_file == 1 && snapshot.files[1].asn == 4);
    assert(snapshot.receive_end.lfn == 300);
}

static int initialize_fail_write;
static int initialize_writes;
static int initialize_fail_sync;
static int initialize_syncs;

static int test_initialize_write(void *context, uint32_t mirror, uint64_t offset, const void *buffer, size_t size)
{
    if (initialize_writes++ == initialize_fail_write) {
        test_store_t *store = context;
        assert(pwrite(store->handles[mirror], buffer, 256, (off_t)offset) == 256);
        return -1;
    }
    return test_write(context, mirror, offset, buffer, size);
}

static int test_initialize_sync(void *context, uint32_t mirror)
{
    if (initialize_syncs++ == initialize_fail_sync) {
        return -1;
    }
    return test_sync(context, mirror);
}

static void test_initialize(test_store_t *store)
{
    redo_mb_io_t io = test_io(store);
    redo_mb_snapshot_t loaded;
    for (int failure = -1; failure < 14; failure++) {
        unsigned char empty[REDO_MB_PAGE_SIZE] = {0};
        uint64_t offset = (uint64_t)redo_mb_page_id(5) * REDO_MB_PAGE_SIZE;
        for (uint32_t mirror = 0; mirror < 2; mirror++) {
            assert(test_write(store, mirror, offset, empty, sizeof(empty)) == 0);
        }
        redo_mb_snapshot_t old = test_snapshot(5);
        test_set_end(&old, 300);
        assert(redo_mb_publish(&io, &old) == REDO_MB_OK);
        assert(redo_mb_publish(&io, &old) == REDO_MB_OK);
        redo_mb_snapshot_t fresh = test_snapshot(5);
        fresh.flags |= REDO_MB_CONTINUOUS;
        fresh.identity.history++;
        assert(redo_mb_read(&io, &fresh.identity, &loaded) == REDO_MB_IDENTITY);
        assert(redo_mb_publish(&io, &fresh) == REDO_MB_IDENTITY);
        redo_mb_snapshot_t wrong = fresh;
        wrong.flags |= REDO_MB_REBUILD;
        assert(redo_mb_initialize(&io, &wrong) == REDO_MB_INVALID);
        assert(redo_mb_read(&io, &old.identity, &loaded) == REDO_MB_OK);
        io.write = test_initialize_write;
        io.sync = test_initialize_sync;
        initialize_fail_write = failure < 8 ? failure : -1;
        initialize_fail_sync = failure >= 8 ? failure - 8 : -1;
        initialize_writes = 0;
        initialize_syncs = 0;
        int result = redo_mb_initialize(&io, &fresh);
        assert(result == (failure < 0 ? REDO_MB_OK : REDO_MB_IO_ERROR));
        /* A second interrupted cleanup must not depend on a surviving bank. */
        initialize_fail_write = 3;
        initialize_fail_sync = -1;
        initialize_writes = 0;
        initialize_syncs = 0;
        assert(redo_mb_initialize(&io, &fresh) == REDO_MB_IO_ERROR);
        io.write = test_write;
        io.sync = test_sync;
        /* Retry reconstructs from the current frozen layout, never the old endpoint. */
        assert(redo_mb_initialize(&io, &fresh) == REDO_MB_OK);
        assert(redo_mb_read(&io, &fresh.identity, &loaded) == REDO_MB_OK);
        assert(loaded.receive_end.lfn == 0 && loaded.sequence == 2 && fresh.sequence == 2);
        assert(loaded.owner_epoch == 1);
        assert(loaded.flags == (REDO_MB_INITIALIZED | REDO_MB_CONTINUOUS));
        assert(redo_mb_read(&io, &old.identity, &loaded) == REDO_MB_IDENTITY);
        for (uint32_t mirror = 0; mirror < 2; mirror++) {
            for (uint32_t bank = 0; bank < 2; bank++) {
                unsigned char bytes[REDO_MB_BANK_SIZE];
                assert(test_read(store, mirror, offset + bank * REDO_MB_BANK_SIZE, bytes, sizeof(bytes)) == 0);
                assert(redo_mb_decode(bytes, &loaded) == REDO_MB_OK);
                assert(loaded.identity.history == fresh.identity.history);
            }
        }
    }
    puts("PASS: demotion initialization, strict reads, write/sync failures and repeated torn cleanup");
}

static int test_writer(const char *first, const char *second)
{
    test_store_t store = {{open(first, O_RDWR), open(second, O_RDWR)}, -1, 0, 0};
    assert(store.handles[0] >= 0 && store.handles[1] >= 0);
    redo_mb_io_t io = test_io(&store);
    redo_mb_snapshot_t snapshot = test_snapshot(3);
    redo_mb_snapshot_t other = test_snapshot(4);
    assert(redo_mb_publish(&io, &other) == REDO_MB_OK);
    for (uint64_t lfn = 1; lfn <= 60; lfn++) {
        test_set_end(&snapshot, lfn);
        assert(redo_mb_publish(&io, &snapshot) == REDO_MB_OK);
        usleep(1000);
    }
    close(store.handles[0]);
    close(store.handles[1]);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "writer") == 0) {
        return test_writer(argv[2], argv[3]);
    }
    test_codec();
    char first[] = "/tmp/ograc-mailbox-a-XXXXXX";
    char second[] = "/tmp/ograc-mailbox-b-XXXXXX";
    test_store_t store = {{mkstemp(first), mkstemp(second)}, -1, 0, 0};
    assert(store.handles[0] >= 0 && store.handles[1] >= 0);
    for (unsigned int mirror = 0; mirror < 2; mirror++) {
        assert(ftruncate(store.handles[mirror],
            (off_t)(REDO_MB_PAGE_BEGIN + REDO_MB_SOURCE_COUNT) * REDO_MB_PAGE_SIZE) == 0);
        unsigned char reserved[REDO_MB_PAGE_SIZE];
        memset(reserved, 0x5a, sizeof(reserved));
        assert(pwrite(store.handles[mirror], reserved, sizeof(reserved), 0) == sizeof(reserved));
    }
    test_mirrors(&store);
    test_reuse(&store);
    test_initialize(&store);
    pid_t writer = fork();
    assert(writer >= 0);
    if (writer == 0) {
        execl(argv[0], argv[0], "writer", first, second, (char *)NULL);
        _exit(127);
    }
    redo_mb_io_t io = test_io(&store);
    redo_mb_snapshot_t expected = test_snapshot(3);
    redo_mb_snapshot_t loaded;
    uint64_t previous = 0;
    for (unsigned int attempt = 0; attempt < 10000 && previous < 60; attempt++) {
        int result = redo_mb_read(&io, &expected.identity, &loaded);
        assert(result == REDO_MB_OK || result == REDO_MB_EMPTY || result == REDO_MB_AGAIN ||
            result == REDO_MB_CORRUPT);
        if (result == REDO_MB_OK) {
            assert(loaded.receive_end.lfn >= previous);
            assert(loaded.files[0].last_lfn == loaded.receive_end.lfn);
            previous = loaded.receive_end.lfn;
        }
        usleep(1000);
    }
    int status = 0;
    assert(waitpid(writer, &status, 0) == writer);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0 && previous == 60);
    expected = test_snapshot(4);
    assert(redo_mb_read(&io, &expected.identity, &loaded) == REDO_MB_OK);
    assert(loaded.sequence == 1 && loaded.receive_end.lfn == 0);
    for (unsigned int mirror = 0; mirror < 2; mirror++) {
        unsigned char reserved[REDO_MB_PAGE_SIZE];
        assert(pread(store.handles[mirror], reserved, sizeof(reserved), 0) == sizeof(reserved));
        for (size_t byte = 0; byte < sizeof(reserved); byte++) {
            assert(reserved[byte] == 0x5a);
        }
        close(store.handles[mirror]);
    }
    unlink(first);
    unlink(second);
    puts("redo mailbox: codec, torn mirrors, fencing, reuse and independent exec passed");
    return 0;
}
