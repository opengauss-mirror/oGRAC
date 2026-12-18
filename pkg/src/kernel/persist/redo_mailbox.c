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
 * redo_mailbox.c
 *
 *
 * IDENTIFICATION
 * src/kernel/persist/redo_mailbox.c
 *
 * -------------------------------------------------------------------------
 */
#include "redo_mailbox.h"
#include "cm_checksum.h"
#include <stdlib.h>
#include <string.h>

#define REDO_MB_MAGIC UINT64_C(0x3142584f424d4452)
#define REDO_MB_FORMAT 2U
#define REDO_MB_PARA_FORMAT 3U
#define REDO_MB_CRC_OFFSET 124U
#define REDO_MB_RECEIVE_OFFSET 128U
#define REDO_MB_CONTINUOUS_OFFSET 184U
#define REDO_MB_CERT_OFFSET 256U
#define REDO_MB_FILES_OFFSET 320U
#define REDO_MB_FILE_BYTES 24U
#define REDO_MB_HEAD_OFFSET (REDO_MB_FILES_OFFSET + REDO_MB_FILE_COUNT * REDO_MB_FILE_BYTES)
#define REDO_MB_REUSE_OFFSET (REDO_MB_HEAD_OFFSET + REDO_MB_HEAD_SIZE)
#define REDO_MB_PAYLOAD_SIZE (REDO_MB_REUSE_OFFSET + 1024U)

_Static_assert(REDO_MB_PAYLOAD_SIZE == 8000U, "mailbox payload layout");
_Static_assert(REDO_MB_PAYLOAD_SIZE <= REDO_MB_BANK_SIZE, "mailbox bank capacity");
_Static_assert(2 * REDO_MB_BANK_SIZE == REDO_MB_PAGE_SIZE, "mailbox page capacity");

static void redo_mb_put32(unsigned char *buffer, uint32_t value)
{
    for (unsigned int byte = 0; byte < 4; byte++) {
        buffer[byte] = (unsigned char)(value >> (8 * byte));
    }
}

static void redo_mb_put64(unsigned char *buffer, uint64_t value)
{
    for (unsigned int byte = 0; byte < 8; byte++) {
        buffer[byte] = (unsigned char)(value >> (8 * byte));
    }
}

static uint32_t redo_mb_get32(const unsigned char *buffer)
{
    uint32_t value = 0;
    for (unsigned int byte = 0; byte < 4; byte++) {
        value |= (uint32_t)buffer[byte] << (8 * byte);
    }
    return value;
}

static uint64_t redo_mb_get64(const unsigned char *buffer)
{
    uint64_t value = 0;
    for (unsigned int byte = 0; byte < 8; byte++) {
        value |= (uint64_t)buffer[byte] << (8 * byte);
    }
    return value;
}

/* Same CRC32C as cm_get_checksum() (init/final 0xffffffff), with the on-disk
 * checksum field contributing four zero bytes.  Keeping the algorithm identical
 * preserves the disk format while using the common CRC32C implementation. */
static uint32_t redo_mb_crc(const unsigned char *buffer)
{
    unsigned char bank[REDO_MB_BANK_SIZE];
    memcpy(bank, buffer, REDO_MB_BANK_SIZE);
    memset(bank + REDO_MB_CRC_OFFSET, 0, sizeof(uint32_t));
    return cm_get_checksum(bank, REDO_MB_BANK_SIZE);
}

static void redo_mb_put_point(unsigned char *buffer, const log_point_t *point)
{
    redo_mb_put32(buffer, point->asn);
    redo_mb_put32(buffer + 4, point->block_id);
    /* Widen the 46-bit field before shifting to preserve its high bits. */
    redo_mb_put64(buffer + 8, ((uint64_t)point->lfn << 18) | point->rst_id);
    redo_mb_put64(buffer + 16, point->lsn);
}

static void redo_mb_get_point(const unsigned char *buffer, log_point_t *point)
{
    point->asn = redo_mb_get32(buffer);
    point->block_id = redo_mb_get32(buffer + 4);
    point->rst_id = (uint32_t)(redo_mb_get64(buffer + 8) & REDO_MB_RST_MAX);
    point->lfn = redo_mb_get64(buffer + 8) >> 18;
    point->lsn = redo_mb_get64(buffer + 16);
}

static void redo_mb_put_file(unsigned char *buffer, const redo_mb_file_t *file)
{
    redo_mb_put32(buffer, file->rst_id | (file->flags << 18));
    redo_mb_put32(buffer + 4, file->asn);
    redo_mb_put32(buffer + 8, file->valid_begin);
    redo_mb_put32(buffer + 12, file->committed_end);
    redo_mb_put64(buffer + 16, file->last_lfn);
}

static void redo_mb_get_file(const unsigned char *buffer, redo_mb_file_t *file)
{
    uint32_t identity = redo_mb_get32(buffer);
    file->rst_id = identity & REDO_MB_RST_MAX;
    file->flags = identity >> 18;
    file->asn = redo_mb_get32(buffer + 4);
    file->valid_begin = redo_mb_get32(buffer + 8);
    file->committed_end = redo_mb_get32(buffer + 12);
    file->last_lfn = redo_mb_get64(buffer + 16);
}

uint32_t redo_mb_page_id(uint32_t node_id)
{
    return node_id < REDO_MB_SOURCE_COUNT ? REDO_MB_PAGE_BEGIN + node_id : UINT32_MAX;
}

int redo_mb_point_compare(const log_point_t *left, const log_point_t *right)
{
    if (left->rst_id != right->rst_id) {
        return left->rst_id < right->rst_id ? -1 : 1;
    }
    if (left->asn != right->asn) {
        return left->asn < right->asn ? -1 : 1;
    }
    if (left->block_id != right->block_id) {
        return left->block_id < right->block_id ? -1 : 1;
    }
    if (left->lfn != right->lfn) {
        return left->lfn < right->lfn ? -1 : 1;
    }
    return 0;
}

static int redo_mb_valid_file(const redo_mb_file_t *file)
{
    if (file->rst_id > REDO_MB_RST_MAX || file->flags > 31 || file->last_lfn > REDO_MB_LFN_MAX ||
        file->valid_begin > file->committed_end) {
        return 0;
    }
    if ((file->flags & REDO_MB_FILE_READY) &&
        ((file->flags & (REDO_MB_FILE_DROPPED | REDO_MB_FILE_RETIRED)) || file->asn == UINT32_MAX)) {
        return 0;
    }
    if ((file->flags & REDO_MB_FILE_EMPTY) &&
        (file->valid_begin != file->committed_end || file->last_lfn != 0)) {
        return 0;
    }
    return 1;
}

int redo_mb_validate(const redo_mb_snapshot_t *snapshot)
{
    if (snapshot == NULL || snapshot->identity.node_id >= REDO_MB_SOURCE_COUNT ||
        snapshot->identity.history == 0 || snapshot->owner_epoch == 0 || snapshot->sequence == 0 ||
        snapshot->file_hwm == 0 || snapshot->file_hwm > REDO_MB_FILE_COUNT ||
        snapshot->current_file >= snapshot->file_hwm || snapshot->active_file >= snapshot->file_hwm ||
        !(snapshot->flags & REDO_MB_INITIALIZED) ||
        (snapshot->flags & ((snapshot->flags & REDO_MB_PARALLEL) ? ~127U : ~63U))) {
        return REDO_MB_INVALID;
    }
    if (snapshot->flags & REDO_MB_PARALLEL) {
        if (snapshot->reuse.prepared || (snapshot->flags & REDO_MB_WAIT_REUSE) ||
            ((snapshot->flags & REDO_MB_REBUILD) && (snapshot->flags & (REDO_MB_CERTIFICATE | REDO_MB_FINAL))) ||
            ((snapshot->flags & REDO_MB_FINAL) &&
             (!(snapshot->flags & REDO_MB_CERTIFICATE) || snapshot->final_point.lfn == 0))) {
            return REDO_MB_INVALID;
        }
        for (uint32_t id = 0; id < snapshot->file_hwm; id++) {
            const redo_mb_file_t *file = &snapshot->files[id];
            if (!redo_mb_valid_file(file) || (file->last_lfn &
                ~(REDO_MB_PARA_CURRENT | REDO_MB_PARA_COVERED | REDO_MB_PARA_BLOCK_MASK)) ||
                ((file->last_lfn & REDO_MB_PARA_COVERED) &&
                (!(file->flags & REDO_MB_FILE_READY) ||
                 (file->last_lfn & REDO_MB_PARA_BLOCK_MASK) > file->committed_end ||
                 (file->last_lfn & REDO_MB_PARA_BLOCK_MASK) < file->valid_begin))) {
                return REDO_MB_INVALID;
            }
        }
        return REDO_MB_OK;
    }
    if ((snapshot->flags & REDO_MB_CONTINUOUS) &&
        (redo_mb_point_compare(&snapshot->continuous_end, &snapshot->receive_end) > 0 ||
        snapshot->continuous_end.lfn > snapshot->receive_end.lfn)) {
        return REDO_MB_INVALID;
    }
    if ((snapshot->flags & REDO_MB_REBUILD) &&
        (!(snapshot->flags & REDO_MB_CONTINUOUS) ||
        (snapshot->flags & (REDO_MB_CERTIFICATE | REDO_MB_FINAL)))) {
        return REDO_MB_INVALID;
    }
    for (uint32_t file_id = 0; file_id < snapshot->file_hwm; file_id++) {
        if (!redo_mb_valid_file(&snapshot->files[file_id])) {
            return REDO_MB_INVALID;
        }
    }
    if ((snapshot->flags & REDO_MB_CERTIFICATE) &&
        redo_mb_point_compare(&snapshot->covered_point,
            (snapshot->flags & REDO_MB_CONTINUOUS) ? &snapshot->continuous_end : &snapshot->receive_end) > 0) {
        return REDO_MB_INVALID;
    }
    if ((snapshot->flags & REDO_MB_FINAL) &&
        redo_mb_point_compare(&snapshot->final_point, &snapshot->receive_end) != 0) {
        return REDO_MB_INVALID;
    }
    if (snapshot->reuse.prepared) {
        if (snapshot->reuse.prepared != 1 || snapshot->reuse.operation_id == 0 ||
            snapshot->reuse.target >= snapshot->file_hwm || snapshot->reuse.target == snapshot->current_file ||
            !redo_mb_valid_file(&snapshot->reuse.previous) || !redo_mb_valid_file(&snapshot->reuse.replacement) ||
            (snapshot->files[snapshot->reuse.target].flags & REDO_MB_FILE_READY)) {
            return REDO_MB_INVALID;
        }
    } else if (!(snapshot->files[snapshot->current_file].flags & REDO_MB_FILE_READY)) {
        return REDO_MB_INVALID;
    }
    return REDO_MB_OK;
}

int redo_mb_encode(const redo_mb_snapshot_t *snapshot, unsigned char bank[REDO_MB_BANK_SIZE])
{
    if (bank == NULL || redo_mb_validate(snapshot) != REDO_MB_OK) {
        return REDO_MB_INVALID;
    }
    memset(bank, 0, REDO_MB_BANK_SIZE);
    redo_mb_put64(bank, REDO_MB_MAGIC);
    redo_mb_put32(bank + 8, (snapshot->flags & REDO_MB_PARALLEL) ? REDO_MB_PARA_FORMAT : REDO_MB_FORMAT);
    redo_mb_put32(bank + 12, REDO_MB_PAYLOAD_SIZE);
    redo_mb_put64(bank + 16, snapshot->sequence);
    redo_mb_put64(bank + 24, snapshot->owner_epoch);
    redo_mb_put64(bank + 32, snapshot->identity.history);
    redo_mb_put64(bank + 40, snapshot->identity.configuration);
    redo_mb_put32(bank + 48, snapshot->identity.dbid);
    redo_mb_put32(bank + 52, snapshot->identity.node_id);
    redo_mb_put32(bank + 56, snapshot->file_hwm);
    redo_mb_put32(bank + 60, snapshot->current_file);
    redo_mb_put32(bank + 64, snapshot->active_file);
    redo_mb_put32(bank + 68, snapshot->flags);
    redo_mb_put_point(bank + REDO_MB_RECEIVE_OFFSET, &snapshot->receive_end);
    memcpy(bank + REDO_MB_RECEIVE_OFFSET + 24, snapshot->last_batch_digest, 32);
    redo_mb_put_point(bank + REDO_MB_CONTINUOUS_OFFSET, &snapshot->continuous_end);
    redo_mb_put64(bank + REDO_MB_CERT_OFFSET, snapshot->frontier_lsn);
    redo_mb_put_point(bank + REDO_MB_CERT_OFFSET + 8, &snapshot->covered_point);
    redo_mb_put_point(bank + REDO_MB_CERT_OFFSET + 32, &snapshot->final_point);
    for (uint32_t file_id = 0; file_id < REDO_MB_FILE_COUNT; file_id++) {
        redo_mb_put_file(bank + REDO_MB_FILES_OFFSET + file_id * REDO_MB_FILE_BYTES, &snapshot->files[file_id]);
    }
    memcpy(bank + REDO_MB_HEAD_OFFSET, snapshot->current_head, REDO_MB_HEAD_SIZE);
    unsigned char *reuse = bank + REDO_MB_REUSE_OFFSET;
    redo_mb_put32(reuse, snapshot->reuse.prepared);
    redo_mb_put32(reuse + 4, snapshot->reuse.target);
    redo_mb_put64(reuse + 8, snapshot->reuse.operation_id);
    redo_mb_put_file(reuse + 16, &snapshot->reuse.previous);
    redo_mb_put_file(reuse + 40, &snapshot->reuse.replacement);
    redo_mb_put_point(reuse + 64, &snapshot->reuse.basis_rcy);
    memcpy(reuse + 88, snapshot->reuse.head, REDO_MB_HEAD_SIZE);
    /* memset() above zeroed the checksum field, so checksum the bank in place. */
    redo_mb_put32(bank + REDO_MB_CRC_OFFSET, cm_get_checksum(bank, REDO_MB_BANK_SIZE));
    return REDO_MB_OK;
}

int redo_mb_decode(const unsigned char bank[REDO_MB_BANK_SIZE], redo_mb_snapshot_t *snapshot)
{
    if (bank == NULL || snapshot == NULL || redo_mb_get64(bank) != REDO_MB_MAGIC ||
        (redo_mb_get32(bank + 8) != 1U && redo_mb_get32(bank + 8) != REDO_MB_FORMAT &&
         redo_mb_get32(bank + 8) != REDO_MB_PARA_FORMAT) ||
        redo_mb_get32(bank + 12) != REDO_MB_PAYLOAD_SIZE ||
        redo_mb_get32(bank + REDO_MB_CRC_OFFSET) != redo_mb_crc(bank)) {
        return REDO_MB_CORRUPT;
    }
    uint32_t format = redo_mb_get32(bank + 8);
    memset(snapshot, 0, sizeof(*snapshot));
    snapshot->sequence = redo_mb_get64(bank + 16);
    snapshot->owner_epoch = redo_mb_get64(bank + 24);
    snapshot->identity.history = redo_mb_get64(bank + 32);
    snapshot->identity.configuration = redo_mb_get64(bank + 40);
    snapshot->identity.dbid = redo_mb_get32(bank + 48);
    snapshot->identity.node_id = redo_mb_get32(bank + 52);
    snapshot->file_hwm = redo_mb_get32(bank + 56);
    snapshot->current_file = redo_mb_get32(bank + 60);
    snapshot->active_file = redo_mb_get32(bank + 64);
    snapshot->flags = redo_mb_get32(bank + 68);
    if ((format == REDO_MB_PARA_FORMAT) != ((snapshot->flags & REDO_MB_PARALLEL) != 0)) {
        return REDO_MB_CORRUPT;
    }
    redo_mb_get_point(bank + REDO_MB_RECEIVE_OFFSET, &snapshot->receive_end);
    memcpy(snapshot->last_batch_digest, bank + REDO_MB_RECEIVE_OFFSET + 24, 32);
    redo_mb_get_point(bank + REDO_MB_CONTINUOUS_OFFSET, &snapshot->continuous_end);
    snapshot->frontier_lsn = redo_mb_get64(bank + REDO_MB_CERT_OFFSET);
    redo_mb_get_point(bank + REDO_MB_CERT_OFFSET + 8, &snapshot->covered_point);
    redo_mb_get_point(bank + REDO_MB_CERT_OFFSET + 32, &snapshot->final_point);
    if (format == 1U) {
        /* Version 1 had no separately persisted contiguous endpoint. Keep its
         * watermark for compatibility, but invalidate the old certificate. */
        snapshot->continuous_end = snapshot->receive_end;
        snapshot->flags |= REDO_MB_CONTINUOUS;
        snapshot->flags &= ~REDO_MB_CERTIFICATE;
        snapshot->frontier_lsn = 0;
    }
    for (uint32_t file_id = 0; file_id < REDO_MB_FILE_COUNT; file_id++) {
        redo_mb_get_file(bank + REDO_MB_FILES_OFFSET + file_id * REDO_MB_FILE_BYTES, &snapshot->files[file_id]);
    }
    memcpy(snapshot->current_head, bank + REDO_MB_HEAD_OFFSET, REDO_MB_HEAD_SIZE);
    const unsigned char *reuse = bank + REDO_MB_REUSE_OFFSET;
    snapshot->reuse.prepared = redo_mb_get32(reuse);
    snapshot->reuse.target = redo_mb_get32(reuse + 4);
    snapshot->reuse.operation_id = redo_mb_get64(reuse + 8);
    redo_mb_get_file(reuse + 16, &snapshot->reuse.previous);
    redo_mb_get_file(reuse + 40, &snapshot->reuse.replacement);
    redo_mb_get_point(reuse + 64, &snapshot->reuse.basis_rcy);
    memcpy(snapshot->reuse.head, reuse + 88, REDO_MB_HEAD_SIZE);
    return redo_mb_validate(snapshot) == REDO_MB_OK ? REDO_MB_OK : REDO_MB_CORRUPT;
}

static int redo_mb_identity_equal(const redo_mb_identity_t *left, const redo_mb_identity_t *right)
{
    return left->dbid == right->dbid && left->node_id == right->node_id && left->history == right->history &&
        left->configuration == right->configuration;
}

static int redo_mb_io_valid(const redo_mb_io_t *io)
{
    return io != NULL && io->mirror_count > 0 && io->read != NULL;
}

int redo_mb_read(const redo_mb_io_t *io, const redo_mb_identity_t *identity, redo_mb_snapshot_t *snapshot)
{
    if (!redo_mb_io_valid(io) || identity == NULL || identity->node_id >= REDO_MB_SOURCE_COUNT || snapshot == NULL) {
        return REDO_MB_INVALID;
    }
    unsigned char *buffers = calloc(3, REDO_MB_BANK_SIZE);
    redo_mb_snapshot_t *candidate = malloc(sizeof(*candidate));
    if (buffers == NULL || candidate == NULL) {
        free(buffers);
        free(candidate);
        return REDO_MB_IO_ERROR;
    }
    /* The third bank is the first successfully decoded copy of this bank_id;
     * byte-identical mirrors reuse its decode/CRC instead of repeating both. */
    unsigned char *baseline = buffers + 2 * REDO_MB_BANK_SIZE;
    uint64_t offset = (uint64_t)redo_mb_page_id(identity->node_id) * REDO_MB_PAGE_SIZE;
    uint64_t selected = 0;
    int result = REDO_MB_EMPTY;
    for (uint32_t bank_id = 0; bank_id < 2; bank_id++) {
        int complete = 1;
        int have_baseline = 0;
        for (uint32_t mirror = 0; mirror < io->mirror_count; mirror++) {
            unsigned char *buffer = buffers + (mirror == 0 ? 0 : REDO_MB_BANK_SIZE);
            if (io->read(io->context, mirror, offset + bank_id * REDO_MB_BANK_SIZE,
                buffer, REDO_MB_BANK_SIZE) != 0) {
                result = REDO_MB_IO_ERROR;
                complete = 0;
                continue;
            }
            if (have_baseline && memcmp(baseline, buffer, REDO_MB_BANK_SIZE) == 0) {
                /* Exact copy of a bank that already decoded and passed the
                 * identity/sequence checks: same identity, CRC and sequence. */
                continue;
            }
            if (redo_mb_decode(buffer, candidate) != REDO_MB_OK) {
                unsigned char aggregate = 0;
                for (size_t byte = 0; byte < REDO_MB_BANK_SIZE; byte++) {
                    aggregate |= buffer[byte];
                }
                const unsigned char *reference = have_baseline ? baseline : buffers;
                if (mirror != 0 && memcmp(reference, buffer, REDO_MB_BANK_SIZE) != 0) {
                    result = REDO_MB_AGAIN;
                } else if (aggregate != 0 && result == REDO_MB_EMPTY) {
                    result = REDO_MB_CORRUPT;
                }
                complete = 0;
                continue;
            }
            if (!redo_mb_identity_equal(identity, &candidate->identity)) {
                free(candidate);
                free(buffers);
                return REDO_MB_IDENTITY;
            }
            if ((candidate->sequence & 1U) != bank_id) {
                result = REDO_MB_CORRUPT;
                complete = 0;
                continue;
            }
            if (have_baseline) {
                if (memcmp(baseline, buffer, REDO_MB_BANK_SIZE) != 0) {
                    result = REDO_MB_AGAIN;
                    complete = 0;
                    continue;
                }
            } else {
                memcpy(baseline, buffer, REDO_MB_BANK_SIZE);
                have_baseline = 1;
            }
        }
        if (complete && candidate->sequence > selected) {
            *snapshot = *candidate;
            selected = candidate->sequence;
        } else if (complete && candidate->sequence == selected) {
            unsigned char previous[REDO_MB_BANK_SIZE];
            redo_mb_encode(snapshot, previous);
            const unsigned char *canonical = have_baseline ? baseline : buffers;
            if (memcmp(previous, canonical, REDO_MB_BANK_SIZE) != 0) {
                selected = 0;
                result = REDO_MB_CONFLICT;
                break;
            }
        }
    }
    free(candidate);
    free(buffers);
    return result == REDO_MB_IDENTITY ? result : (selected != 0 ? REDO_MB_OK : result);
}

int redo_mb_read_first_valid(const redo_mb_io_t *io, const redo_mb_identity_t *identity,
    redo_mb_snapshot_t *snapshot)
{
    if (!redo_mb_io_valid(io) || identity == NULL || identity->node_id >= REDO_MB_SOURCE_COUNT || snapshot == NULL) {
        return REDO_MB_INVALID;
    }
    unsigned char *buffer = malloc(REDO_MB_BANK_SIZE);
    redo_mb_snapshot_t *candidate = malloc(sizeof(*candidate));
    if (buffer == NULL || candidate == NULL) {
        free(buffer);
        free(candidate);
        return REDO_MB_IO_ERROR;
    }
    uint64_t offset = (uint64_t)redo_mb_page_id(identity->node_id) * REDO_MB_PAGE_SIZE;
    int result = REDO_MB_EMPTY;
    for (uint32_t mirror = 0; mirror < io->mirror_count; mirror++) {
        uint64_t selected = 0;
        for (uint32_t bank_id = 0; bank_id < 2; bank_id++) {
            if (io->read(io->context, mirror, offset + bank_id * REDO_MB_BANK_SIZE,
                buffer, REDO_MB_BANK_SIZE) != 0) {
                result = REDO_MB_IO_ERROR;
                continue;
            }
            if (redo_mb_decode(buffer, candidate) != REDO_MB_OK) {
                unsigned char aggregate = 0;
                for (size_t byte = 0; byte < REDO_MB_BANK_SIZE; byte++) {
                    aggregate |= buffer[byte];
                }
                if (aggregate != 0 && result == REDO_MB_EMPTY) {
                    result = REDO_MB_CORRUPT;
                }
                continue;
            }
            /* A different source lifetime must not fall back to stale evidence. */
            if (!redo_mb_identity_equal(identity, &candidate->identity)) {
                result = REDO_MB_IDENTITY;
                goto finished;
            }
            if ((candidate->sequence & 1U) != bank_id) {
                result = REDO_MB_CORRUPT;
                continue;
            }
            if (candidate->sequence > selected) {
                selected = candidate->sequence;
                *snapshot = *candidate;
            }
        }
        if (selected != 0) {
            result = REDO_MB_OK;
            break;
        }
    }
finished:
    free(buffer);
    free(candidate);
    return result;
}

int redo_mb_recover(const redo_mb_io_t *io, const redo_mb_identity_t *identity, redo_mb_snapshot_t *snapshot)
{
    if (!redo_mb_io_valid(io) || io->write == NULL || io->sync == NULL || identity == NULL || snapshot == NULL ||
        identity->node_id >= REDO_MB_SOURCE_COUNT) {
        return REDO_MB_INVALID;
    }
    unsigned char *buffers = calloc(2, REDO_MB_BANK_SIZE);
    redo_mb_snapshot_t *candidate = malloc(sizeof(*candidate));
    if (buffers == NULL || candidate == NULL) {
        free(buffers);
        free(candidate);
        return REDO_MB_IO_ERROR;
    }
    uint64_t selected = 0;
    uint32_t selected_bank = 0;
    int unreadable = 0;
    uint64_t page_offset = (uint64_t)redo_mb_page_id(identity->node_id) * REDO_MB_PAGE_SIZE;
    int result = REDO_MB_EMPTY;
    for (uint32_t mirror = 0; mirror < io->mirror_count; mirror++) {
        for (uint32_t bank_id = 0; bank_id < 2; bank_id++) {
            if (io->read(io->context, mirror, page_offset + bank_id * REDO_MB_BANK_SIZE,
                buffers, REDO_MB_BANK_SIZE) != 0) {
                result = REDO_MB_IO_ERROR;
                unreadable = 1;
                continue;
            }
            if (redo_mb_decode(buffers, candidate) != REDO_MB_OK) {
                unsigned char aggregate = 0;
                for (size_t byte = 0; byte < REDO_MB_BANK_SIZE; byte++) {
                    aggregate |= buffers[byte];
                }
                if (aggregate != 0) {
                    result = REDO_MB_CORRUPT;
                }
                continue;
            }
            if (!redo_mb_identity_equal(identity, &candidate->identity)) {
                result = REDO_MB_IDENTITY;
                selected = 0;
                goto finished;
            }
            if ((candidate->sequence & 1U) != bank_id) {
                result = REDO_MB_CORRUPT;
                selected = 0;
                goto finished;
            }
            if (candidate->sequence > selected) {
                selected = candidate->sequence;
                selected_bank = bank_id;
                *snapshot = *candidate;
                memcpy(buffers + REDO_MB_BANK_SIZE, buffers, REDO_MB_BANK_SIZE);
            } else if (candidate->sequence == selected &&
                memcmp(buffers, buffers + REDO_MB_BANK_SIZE, REDO_MB_BANK_SIZE) != 0) {
                result = REDO_MB_CONFLICT;
                selected = 0;
                goto finished;
            }
        }
    }
    if (unreadable) {
        result = REDO_MB_IO_ERROR;
        goto finished;
    }
    if (selected != 0) {
        result = REDO_MB_OK;
        for (uint32_t mirror = 0; mirror < io->mirror_count; mirror++) {
            if (io->write(io->context, mirror, page_offset + selected_bank * REDO_MB_BANK_SIZE,
                buffers + REDO_MB_BANK_SIZE, REDO_MB_BANK_SIZE) != 0 || io->sync(io->context, mirror) != 0) {
                result = REDO_MB_IO_ERROR;
                break;
            }
        }
    }
finished:
    free(buffers);
    free(candidate);
    return result;
}

static int redo_mb_initialize_internal(const redo_mb_io_t *io, redo_mb_snapshot_t *snapshot, int parallel)
{
    /* A parallel BUILD can seal an absent source. Encoding below validates
     * its membership version before either existing bank is cleared. */
    uint32_t required = parallel ? (REDO_MB_INITIALIZED | REDO_MB_PARALLEL | REDO_MB_CERTIFICATE) :
        (REDO_MB_INITIALIZED | REDO_MB_CONTINUOUS);
    if (!redo_mb_io_valid(io) || io->write == NULL || io->sync == NULL || snapshot == NULL ||
        snapshot->identity.node_id >= REDO_MB_SOURCE_COUNT ||
        (snapshot->flags != required && (!parallel || snapshot->flags != (required | REDO_MB_FINAL))) ||
        snapshot->reuse.prepared ||
        (parallel && (snapshot->frontier_lsn == 0 || snapshot->frontier_lsn == UINT64_MAX)) ||
        redo_mb_point_compare(&snapshot->receive_end, &snapshot->continuous_end) != 0 ||
        snapshot->receive_end.lfn != snapshot->continuous_end.lfn) {
        return REDO_MB_INVALID;
    }
    unsigned char *bank = malloc(REDO_MB_BANK_SIZE);
    redo_mb_snapshot_t *verified = malloc(sizeof(*verified));
    if (bank == NULL || verified == NULL) {
        free(bank);
        free(verified);
        return REDO_MB_IO_ERROR;
    }
    /* Validate the freshly scanned baseline before destroying any old bank.
     * Only fenced demotion or exclusive parallel BUILD may start a new lifetime. */
    snapshot->sequence = 1;
    snapshot->owner_epoch = 1;
    int result = redo_mb_encode(snapshot, bank);
    if (result != REDO_MB_OK) {
        goto done;
    }
    memset(bank, 0, REDO_MB_BANK_SIZE);
    uint64_t offset = (uint64_t)redo_mb_page_id(snapshot->identity.node_id) * REDO_MB_PAGE_SIZE;
    for (uint32_t mirror = 0; mirror < io->mirror_count; mirror++) {
        for (uint32_t id = 0; id < 2; id++) {
            if (io->write(io->context, mirror, offset + id * REDO_MB_BANK_SIZE, bank, REDO_MB_BANK_SIZE) != 0) {
                result = REDO_MB_IO_ERROR;
                goto done;
            }
        }
        if (io->sync(io->context, mirror) != 0) {
            result = REDO_MB_IO_ERROR;
            goto done;
        }
    }
    /* Interrupted initialization is retried by clearing all banks again;
     * neither old identities nor surviving sequences authorize the baseline. */
    snapshot->sequence = 0;
    result = redo_mb_publish(io, snapshot);
    if (result == REDO_MB_OK) {
        result = redo_mb_publish(io, snapshot);
    }
    if (result == REDO_MB_OK) {
        result = redo_mb_read(io, &snapshot->identity, verified);
        if (result == REDO_MB_OK && verified->sequence != snapshot->sequence) {
            result = REDO_MB_CONFLICT;
        }
    }
done:
    free(verified);
    free(bank);
    return result;
}

int redo_mb_initialize(const redo_mb_io_t *io, redo_mb_snapshot_t *snapshot)
{
    return redo_mb_initialize_internal(io, snapshot, 0);
}

int redo_mb_initialize_parallel(const redo_mb_io_t *io, redo_mb_snapshot_t *snapshot)
{
    return redo_mb_initialize_internal(io, snapshot, 1);
}

int redo_mb_publish(const redo_mb_io_t *io, redo_mb_snapshot_t *snapshot)
{
    if (!redo_mb_io_valid(io) || io->write == NULL || io->sync == NULL || snapshot == NULL ||
        snapshot->sequence == UINT64_MAX) {
        return REDO_MB_INVALID;
    }
    unsigned char *bank = malloc(REDO_MB_BANK_SIZE);
    redo_mb_snapshot_t *previous = malloc(sizeof(*previous));
    if (bank == NULL || previous == NULL) {
        free(bank);
        free(previous);
        return REDO_MB_IO_ERROR;
    }
    int existing = redo_mb_read(io, &snapshot->identity, previous);
    if ((existing != REDO_MB_OK && existing != REDO_MB_EMPTY) ||
        (existing == REDO_MB_EMPTY && snapshot->sequence != 0) ||
        (existing == REDO_MB_OK && (previous->sequence != snapshot->sequence ||
        previous->owner_epoch > snapshot->owner_epoch ||
        redo_mb_point_compare(&snapshot->receive_end, &previous->receive_end) < 0 ||
        snapshot->receive_end.lfn < previous->receive_end.lfn ||
        ((previous->flags & REDO_MB_CONTINUOUS) && (snapshot->flags & REDO_MB_CONTINUOUS) &&
        (redo_mb_point_compare(&snapshot->continuous_end, &previous->continuous_end) < 0 ||
        snapshot->continuous_end.lfn < previous->continuous_end.lfn) &&
        (!(snapshot->flags & REDO_MB_REBUILD) || snapshot->owner_epoch <= previous->owner_epoch ||
        (snapshot->flags & REDO_MB_CERTIFICATE))) ||
        ((previous->flags & REDO_MB_FINAL) &&
        (((snapshot->flags & REDO_MB_FINAL) &&
        redo_mb_point_compare(&snapshot->receive_end, &previous->receive_end) != 0) ||
        (!(snapshot->flags & REDO_MB_FINAL) && snapshot->owner_epoch <= previous->owner_epoch)))))) {
        free(previous);
        free(bank);
        return existing == REDO_MB_OK || existing == REDO_MB_EMPTY ? REDO_MB_CONFLICT : existing;
    }
    free(previous);
    uint64_t previous_sequence = snapshot->sequence;
    snapshot->sequence++;
    int result = redo_mb_encode(snapshot, bank);
    if (result == REDO_MB_OK) {
        uint64_t offset = (uint64_t)redo_mb_page_id(snapshot->identity.node_id) * REDO_MB_PAGE_SIZE +
            (snapshot->sequence & 1U) * REDO_MB_BANK_SIZE;
        for (uint32_t mirror = 0; mirror < io->mirror_count; mirror++) {
            if (io->write(io->context, mirror, offset, bank, REDO_MB_BANK_SIZE) != 0 ||
                io->sync(io->context, mirror) != 0) {
                result = REDO_MB_IO_ERROR;
                break;
            }
        }
    }
    if (result != REDO_MB_OK) {
        snapshot->sequence = previous_sequence;
    }
    free(bank);
    return result;
}

static int redo_mb_prepare_reuse_common(redo_mb_snapshot_t *snapshot, uint32_t target,
    const redo_mb_file_t *replacement, const unsigned char head[REDO_MB_HEAD_SIZE],
    const log_point_t *persistent_rcy, uint64_t operation_id, uint32_t allow_rewind)
{
    if (snapshot == NULL || replacement == NULL || head == NULL || persistent_rcy == NULL || operation_id == 0 ||
        snapshot->reuse.prepared || target >= snapshot->file_hwm || target == snapshot->current_file ||
        !redo_mb_valid_file(replacement) ||
        !(replacement->flags & REDO_MB_FILE_READY) || !(replacement->flags & REDO_MB_FILE_EMPTY) ||
        (snapshot->flags & REDO_MB_FINAL)) {
        return REDO_MB_INVALID;
    }
    redo_mb_file_t *previous = &snapshot->files[target];
    /* Keep an EOF checkpoint's file so recovery can discover its successor
     * when it restarts from the persisted ASN. */
    if ((previous->flags & (REDO_MB_FILE_DROPPED | REDO_MB_FILE_RETIRED)) ||
        (!allow_rewind && !(previous->flags & REDO_MB_FILE_EMPTY) &&
        (!(previous->flags & REDO_MB_FILE_READY) || !(previous->flags & REDO_MB_FILE_SEALED) ||
        previous->last_lfn == 0 ||
        previous->rst_id > persistent_rcy->rst_id ||
        (previous->rst_id == persistent_rcy->rst_id && previous->asn > persistent_rcy->asn) ||
        previous->last_lfn > persistent_rcy->lfn ||
        (previous->rst_id == persistent_rcy->rst_id && previous->asn == persistent_rcy->asn &&
        previous->committed_end >= persistent_rcy->block_id)))) {
        return REDO_MB_AGAIN;
    }
    snapshot->reuse.prepared = 1;
    snapshot->reuse.target = target;
    snapshot->reuse.operation_id = operation_id;
    snapshot->reuse.previous = *previous;
    snapshot->reuse.replacement = *replacement;
    snapshot->reuse.basis_rcy = *persistent_rcy;
    memcpy(snapshot->reuse.head, head, REDO_MB_HEAD_SIZE);
    previous->flags = (previous->flags & ~REDO_MB_FILE_READY) | REDO_MB_FILE_RETIRED;
    return REDO_MB_OK;
}

int redo_mb_prepare_reuse(redo_mb_snapshot_t *snapshot, uint32_t target, const redo_mb_file_t *replacement,
    const unsigned char head[REDO_MB_HEAD_SIZE], const log_point_t *persistent_rcy, uint64_t operation_id)
{
    return redo_mb_prepare_reuse_common(snapshot, target, replacement, head, persistent_rcy, operation_id, 0);
}

int redo_mb_prepare_rewind(redo_mb_snapshot_t *snapshot, uint32_t target, const redo_mb_file_t *replacement,
    const unsigned char head[REDO_MB_HEAD_SIZE], const log_point_t *persistent_rcy, uint64_t operation_id)
{
    return redo_mb_prepare_reuse_common(snapshot, target, replacement, head, persistent_rcy, operation_id, 1);
}

int redo_mb_commit_reuse(redo_mb_snapshot_t *snapshot)
{
    if (snapshot == NULL || !snapshot->reuse.prepared || redo_mb_validate(snapshot) != REDO_MB_OK) {
        return REDO_MB_INVALID;
    }
    snapshot->files[snapshot->current_file].flags |= REDO_MB_FILE_SEALED;
    snapshot->current_file = snapshot->reuse.target;
    snapshot->files[snapshot->current_file] = snapshot->reuse.replacement;
    memcpy(snapshot->current_head, snapshot->reuse.head, REDO_MB_HEAD_SIZE);
    if (snapshot->active_file == snapshot->current_file) {
        for (uint32_t distance = 1; distance < snapshot->file_hwm; distance++) {
            uint32_t file_id = (snapshot->current_file + distance) % snapshot->file_hwm;
            if (snapshot->files[file_id].flags & REDO_MB_FILE_READY) {
                snapshot->active_file = file_id;
                break;
            }
        }
    }
    memset(&snapshot->reuse, 0, sizeof(snapshot->reuse));
    return REDO_MB_OK;
}
