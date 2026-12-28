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
 */

#include <sys/types.h>
#include <sys/stat.h>
#include <time.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <signal.h>
#include <stdarg.h>
#include "ogbackup_module.h"
#include "ogbackup_info.h"
#include "ogbackup.h"
#include "ogbackup_common.h"
#include "unistd.h"
#include "cm_file.h"
#include "ogbackup_backup.h"
#include "ogbackup_log.h"

#define OGBAK_BACKUP_RETRY_MAX_NUM 2
#define OGBAK_BACKUP_CECHK_ONLINE_TIME 5
/* Replaces -c when the backup statement is sent on stdin. ogsql then returns the SQL status. */
static char g_ogsql_exit_on_error_opt[] = "-e";

const struct option ogbak_backup_options[] = {
    {OGBAK_LONG_OPTION_BACKUP, no_argument, NULL, OGBAK_PARSE_OPTION_COMMON},
    {OGBAK_LONG_OPTION_USER, required_argument, NULL, OGBAK_SHORT_OPTION_USER},
    {OGBAK_LONG_OPTION_PASSWORD, required_argument, NULL, OGBAK_SHORT_OPTION_PASSWORD},
    {OGBAK_LONG_OPTION_PASSWORD_FILE, required_argument, NULL, OGBAK_PARSE_OPTION_PASSWORD_FILE},
    {OGBAK_LONG_OPTION_HOST, required_argument, NULL, OGBAK_SHORT_OPTION_HOST},
    {OGBAK_LONG_OPTION_PORT, required_argument, NULL, OGBAK_SHORT_OPTION_PORT},
    {OGBAK_LONG_OPTION_TARGET_DIR, required_argument, NULL, OGBAK_SHORT_OPTION_TARGET_DIR},
    {OGBAK_LONG_OPTION_DEFAULTS_FILE, required_argument, NULL, OGBAK_SHORT_OPTION_DEFAULTS_FILE},
    {OGBAK_LONG_OPTION_SOCKET, required_argument, NULL, OGBAK_SHORT_OPTION_SOCKET},
    {OGBAK_LONG_OPTION_DATA_DIR, required_argument, NULL, OGBAK_SHORT_OPTION_DATA_DIR},
    {OGBAK_LONG_OPTION_INCREMENTAL, no_argument, NULL, OGBAK_SHORT_OPTION_INCREMENTAL},
    {OGBAK_LONG_OPTION_INCREMENTAL_CUMULATIVE, no_argument, NULL, OGBAK_SHORT_OPTION_INCREMENTAL_CUMULATIVE},
    {OGBAK_LONG_OPTION_DATABASESEXCLUDE, required_argument, NULL, OGBAK_SHORT_OPTION_DATABASES_EXCLUDE},
    {OGBAK_LONG_OPTION_PARALLEL, required_argument, NULL, OGBAK_SHORT_OPTION_PARALLEL},
    {OGBAK_LONG_OPTION_COMPRESS, required_argument, NULL, OGBAK_SHORT_OPTION_COMPRESS},
    {OGBAK_LONG_OPTION_BUFFER, required_argument, NULL, OGBAK_SHORT_OPTION_BUFFER},
    {OGBAK_LONG_OPTION_SKIP_BADBLOCK, no_argument, NULL, OGBAK_SHORT_OPTION_SKIP_BADBLOCK},
    {0, 0, 0, 0}
};

#define OGSQL_CONNEOG_CLOSED_32 "tcp connection is closed, reason: 32"

static status_t ogbak_append_statement(char *statement, uint64_t len, const char *format, ...)
{
    if (statement == NULL || format == NULL || len == 0) {
        return OG_ERROR;
    }

    uint64_t curr_len = strlen(statement);
    if (curr_len >= len) {
        return OG_ERROR;
    }

    va_list args;
    va_start(args, format);
    errno_t ret = vsnprintf_s(statement + curr_len, len - curr_len, len - curr_len - 1, format, args);
    va_end(args);
    if (ret == -1) {
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t ogbak_append_backup_password(char *statement, uint64_t len, const char *password)
{
    if (password == NULL || password[0] == '\0') {
        return OG_ERROR;
    }
    size_t password_len = strlen(password);
    if (password_len >= OG_PASSWORD_BUFFER_SIZE) {
        return OG_ERROR;
    }
    char *escaped = (char *)malloc(password_len * 2 + 1);
    if (escaped == NULL) {
        return OG_ERROR;
    }
    size_t used = 0;
    status_t status = OG_SUCCESS;
    for (size_t i = 0; i < password_len; i++) {
        if (password[i] == '\n' || password[i] == '\r') {
            status = OG_ERROR;
            break;
        }
        if (password[i] == '\'') {
            escaped[used++] = '\'';
        }
        escaped[used++] = password[i];
    }
    escaped[used] = '\0';
    if (status == OG_SUCCESS) {
        status = ogbak_append_statement(statement, len, " PASSWORD '%s'", escaped);
    }
    (void)memset_s(escaped, password_len * 2 + 1, 0, password_len * 2 + 1);
    CM_FREE_PTR(escaped);
    return status;
}

status_t convert_database_string_to_ograc(char *database, char *og_database)
{
    char* ptr = NULL;
    char mid_database[MAX_DATABASE_LENGTH] = {0};
    char *split = strtok_s(database, " ", &ptr);
    if (split == NULL) {
        return OG_ERROR;
    }
    while (split) {
        if (strlen(split) >= MAX_DATABASE_LENGTH) {
            return OG_ERROR;
        }
        MEMS_RETURN_IFERR(strcat_s(mid_database, MAX_DATABASE_LENGTH, split));
        MEMS_RETURN_IFERR(strcat_s(mid_database, MAX_DATABASE_LENGTH, OGSQL_EXCLUDE_SUFFIX));
        MEMS_RETURN_IFERR(strcat_s(mid_database, MAX_DATABASE_LENGTH, ","));
        split = strtok_s(NULL, " ", &ptr);
    }
    MEMS_RETURN_IFERR(memcpy_s(og_database, MAX_DATABASE_LENGTH, mid_database, strlen(mid_database) - 1));
    return OG_SUCCESS;
}

status_t generate_ograc_backup_dir(char *target_dir, char *og_backup_dir)
{
    int32 file_fd;
    errno_t ret;
    ret = snprintf_s(og_backup_dir, OGRAC_BACKUP_FILE_LENGTH, OGRAC_BACKUP_FILE_LENGTH - 1,
                     "%s%s", target_dir, OGRAC_BACKUP_DIR);
    PRTS_RETURN_IFERR(ret);
    if (cm_access_file(og_backup_dir, F_OK) != OG_SUCCESS) {
        if (cm_create_dir(og_backup_dir) != OG_SUCCESS) {
            printf("[ogbackup]Failed to create the directory for storing oGRAC bakcup files, ret is :%d\n", errno);
            return OG_ERROR;
        }
    }
    if (cm_open_file(og_backup_dir, O_RDONLY, &file_fd) != OG_SUCCESS) {
        printf("[ogbackup]Failed to open the oGRAC backup files directory. ret is :%d\n", errno);
        return OG_ERROR;
    }
    if (cm_chmod_file(S_IRWXU | S_IRWXG | S_IRWXO, file_fd) != OG_SUCCESS) {
        printf("[ogbackup]Failed to modify the permission on the oGRAC backup files directory. ret is :%d\n", errno);
        cm_close_file(file_fd);
        return OG_ERROR;
    }
    cm_close_file(file_fd);
    return OG_SUCCESS;
}

status_t get_statement_for_ograc(ogbak_param_t* ogbak_param, uint64_t len, char *statement,
    char *databases, char *og_backup_dir)
{
    errno_t ret;
    if (ogbak_param->is_incremental == OG_TRUE) {
        if (ogbak_param->is_incremental_cumulative == OG_TRUE) {
            ret = snprintf_s(statement, len, len - 1, "%s%s%s", OGSQL_INCREMENT_CUMULATIVE_BACKUP_STATEMENT_PREFIX,
                             og_backup_dir, OGSQL_STATEMENT_QUOTE);
        } else {
            ret = snprintf_s(statement, len, len - 1, "%s%s%s", OGSQL_INCREMENT_BACKUP_STATEMENT_PREFIX,
                             og_backup_dir, OGSQL_STATEMENT_QUOTE);
        }
    } else {
        ret = snprintf_s(statement, len, len - 1, "%s%s%s", OGSQL_FULL_BACKUP_STATEMENT_PREFIX,
                         og_backup_dir, OGSQL_STATEMENT_QUOTE);
    }
    if (ret == -1) {
        return OG_ERROR;
    }
    if (ogbak_param->compress_algo.str != NULL) {
        if (ogbak_append_statement(statement, len, "%s%s%s", OGSQL_COMPRESS_OPTION_PREFIX,
            ogbak_param->compress_algo.str, OGSQL_COMPRESS_OPTION_SUFFIX) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    if (ogbak_param->parallelism.str != NULL) {
        if (ogbak_append_statement(statement, len, "%s%s", OGSQL_PARALLELISM_OPTION,
            ogbak_param->parallelism.str) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    if (ogbak_param->databases_exclude.str != NULL) {
        if (ogbak_append_statement(statement, len, "%s%s", OGSQL_EXCLUDE_OPTION, databases) != OG_SUCCESS) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, -1);
            return OG_ERROR;
        }
    }
    if (ogbak_param->buffer_size.str != NULL) {
        if (ogbak_append_statement(statement, len, "%s%s", OGSQL_BUFFER_OPTION,
            ogbak_param->buffer_size.str) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    if (ogbak_param->skip_badblock == OG_TRUE) {
        if (ogbak_append_statement(statement, len, "%s", OGSQL_SKIP_BADBLOCK) != OG_SUCCESS) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, -1);
            return OG_ERROR;
        }
    }
    if (ogbak_param->password_file.str != NULL &&
        ogbak_append_backup_password(statement, len, ogbak_param->password.str) != OG_SUCCESS) {
        printf("[ogbackup]backup encryption password is invalid\n");
        return OG_ERROR;
    }
    if (ogbak_append_statement(statement, len, "%s", OGSQL_STATEMENT_END_CHARACTER) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_SYSTEM_CALL, -1);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}


status_t fill_params_for_ograc_backup(ogbak_param_t* ogbak_param, char *og_params[])
{
    int param_index = 0;
    uint64_t len;
    char databases[MAX_DATABASE_LENGTH] = {0};
    if (fill_params_for_ogsql_login(og_params, &param_index, OGBAK_OGSQL_EXECV_MODE) != OG_SUCCESS) {
        printf("[ogbackup]failed to fill params for ogsql login!\n");
        return OG_ERROR;
    }
    char og_backup_dir[OGRAC_BACKUP_FILE_LENGTH] = {0};
    MEMS_RETURN_IFERR(memset_s(og_backup_dir, OGRAC_BACKUP_FILE_LENGTH, 0, OGRAC_BACKUP_FILE_LENGTH));
    if (generate_ograc_backup_dir(ogbak_param->target_dir.str, (char *)og_backup_dir) != OG_SUCCESS) {
        printf("[ogbackup]generate_ograc_backup_dir failed!\n");
        return OG_ERROR;
    }
    // must use heap space, because the parameter will be passed to the system call method.
    // we fork a child process to execute the system call method, the space on the stack pointed to
    // by the parent process may be released.
    len = strlen(OGSQL_INCREMENT_BACKUP_STATEMENT_PREFIX);
    len = (ogbak_param->is_incremental == OG_TRUE && ogbak_param->is_incremental_cumulative == OG_TRUE) ?
              strlen(OGSQL_INCREMENT_CUMULATIVE_BACKUP_STATEMENT_PREFIX) : len;
    len = len + strlen(og_backup_dir) + strlen(OGSQL_STATEMENT_QUOTE) + strlen(OGSQL_STATEMENT_END_CHARACTER) + 1;
    len += ogbak_param->parallelism.str != NULL ? strlen(OGSQL_PARALLELISM_OPTION) + ogbak_param->parallelism.len : 0;
    len += ogbak_param->compress_algo.str != NULL ? strlen(OGSQL_COMPRESS_OPTION_PREFIX) +
                                        ogbak_param->compress_algo.len + strlen(OGSQL_COMPRESS_OPTION_SUFFIX) : 0;
    len += ogbak_param->buffer_size.str != NULL ? strlen(OGSQL_BUFFER_OPTION) + ogbak_param->buffer_size.len : 0;
    len += ogbak_param->skip_badblock == OG_TRUE ? strlen(OGSQL_SKIP_BADBLOCK) : 0;
    if (ogbak_param->password_file.str != NULL) {
        if (ogbak_param->password.len > (UINT64_MAX - len - strlen(" PASSWORD ''")) / 2) {
            return OG_ERROR;
        }
        len += strlen(" PASSWORD ''") + (uint64_t)ogbak_param->password.len * 2;
    }
    if (ogbak_param->databases_exclude.str != NULL) {
        if (convert_database_string_to_ograc(ogbak_param->databases_exclude.str,
            (char *)databases) != OG_SUCCESS) {
            printf("[ogbackup]database convert to oGRAC failed!\n");
            return OG_ERROR;
        }
        len += strlen(OGSQL_EXCLUDE_OPTION) + strlen(databases);
    }
    char *statement = (char *)malloc(len);
    if (statement == NULL) {
        printf("[ogbackup]failed to apply storage for oGRAC backup!\n");
        OGBAK_RETURN_ERROR_IF_NULL(statement);
    }
    if (get_statement_for_ograc(ogbak_param, len, statement, databases, og_backup_dir) != OG_SUCCESS) {
        CM_FREE_PTR(statement);
        printf("[ogbackup]get statement for oGRAC failed!\n");
        return OG_ERROR;
    }
    og_params[param_index++] = statement;
    og_params[param_index++] = NULL;
    return OG_SUCCESS;
}

void ogbak_check_backup_output(char *output, bool32 *need_retry)
{
    if (strstr(output, OGSQL_CONNEOG_CLOSED_32) != NULL) {
        *need_retry = OG_TRUE;
    }
    return;
}
static status_t ogbak_write_sensitive_statement(int32 fd, const char *statement)
{
    size_t total = strlen(statement);
    size_t written = 0;
    while (written < total) {
        ssize_t current = write(fd, statement + written, total - written);
        if (current < 0 && errno == EINTR) {
            continue;
        }
        if (current <= 0) {
            return OG_ERROR;
        }
        written += (size_t)current;
    }
    return write(fd, "\n", 1) == 1 ? OG_SUCCESS : OG_ERROR;
}

status_t ogbak_do_ogsql_backup(char *path, char *params[], bool32 *retry, bool32 sensitive_statement)
{
    errno_t status = 0;
    int32 pipe_stdin[2] = {-1, -1};
    int32 pipe_stdout[2] = { 0 };
    if (sensitive_statement == OG_TRUE && pipe(pipe_stdin) != EOK) {
        printf("[ogbackup]create protected stdin pipe failed!\n");
        return OG_ERROR;
    }
    if (pipe(pipe_stdout) != EOK) {
        if (pipe_stdin[0] >= 0) {
            close(pipe_stdin[0]);
            close(pipe_stdin[1]);
        }
        printf("[ogbackup]create stdout pipe failed!\n");
        return OG_ERROR;
    }

    pid_t child_pid = fork();
    if (child_pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (sensitive_statement == OG_TRUE) {
            close(pipe_stdin[CHILD_ID]);
            dup2(pipe_stdin[PARENT_ID], STD_IN_ID);
            close(pipe_stdin[PARENT_ID]);
            if (params[OGSQL_STATEMENT_INDEX] != NULL) {
                (void)memset_s(params[OGSQL_STATEMENT_INDEX], strlen(params[OGSQL_STATEMENT_INDEX]), 0,
                    strlen(params[OGSQL_STATEMENT_INDEX]));
            }
            /*
             * Drop the statement from argv so the backup password is not visible in the process
             * list, and ask ogsql to exit with the SQL status. Clearing -c without -e makes ogsql
             * read stdin and then exit 0 even when BACKUP fails.
             */
            params[OGSQL_STATEMENT_INDEX] = NULL;
            params[OGSQL_STATEMENT_INDEX - 1] = g_ogsql_exit_on_error_opt;
        }
        close(pipe_stdout[PARENT_ID]);
        dup2(pipe_stdout[CHILD_ID], STD_OUT_ID);
        status = execv(path, params);
        perror("execve");
        if (status != EOK) {
            printf("[ogbackup]failed to execute shell command %d:%s\n", errno, strerror(errno));
            exit(OG_ERROR);
        }
    } else if (child_pid < 0) {
        if (pipe_stdin[0] >= 0) {
            close(pipe_stdin[0]);
            close(pipe_stdin[1]);
        }
        close(pipe_stdout[PARENT_ID]);
        close(pipe_stdout[CHILD_ID]);
        printf("[ogbackup]failed to fork child process with result %d:%s\n", errno, strerror(errno));
        return OG_ERROR;
    }
    if (sensitive_statement == OG_TRUE) {
        close(pipe_stdin[PARENT_ID]);
        status_t write_status = ogbak_write_sensitive_statement(pipe_stdin[CHILD_ID],
            params[OGSQL_STATEMENT_INDEX]);
        close(pipe_stdin[CHILD_ID]);
        if (write_status != OG_SUCCESS) {
            printf("[ogbackup]send protected backup statement to ogsql failed\n");
        }
        (void)memset_s(params[OGSQL_STATEMENT_INDEX], strlen(params[OGSQL_STATEMENT_INDEX]), 0,
            strlen(params[OGSQL_STATEMENT_INDEX]));
    }
    close(pipe_stdout[CHILD_ID]);
    char output[MAX_STATEMENT_LENGTH];
    bool32 need_retry = OG_FALSE;
    FILE *fp = fdopen(pipe_stdout[PARENT_ID], "r");
    while(fgets(output, MAX_STATEMENT_LENGTH, fp) != NULL) {
        // output ogsql backup result and check the error info
        printf("%s", output);
        ogbak_check_backup_output(output, &need_retry);
    }
    (void)fclose(fp);
    pid_t result;
    do {
        result = waitpid(child_pid, &status, 0);
    } while (result == -1 && errno == EINTR);
    if (result != child_pid) {
        printf("[ogbackup]waitpid for ogsql failed: %s\n", strerror(errno));
        return OG_ERROR;
    }
    if (!WIFEXITED(status)) {
        if (WIFSIGNALED(status)) {
            printf("[ogbackup]error: ogsql terminated by signal %d\n", WTERMSIG(status));
            printf("[ogbackup]warning: unable to confirm the server-side backup result. "
                "Check the backup status before cleanup.\n");
        } else {
            printf("[ogbackup]backup failed: unexpected ogsql status %d\n", status);
        }
        return OG_ERROR;
    }
    if (WEXITSTATUS(status) != 0) {
        printf("[ogbackup]child process exec backup failed, exit code=%d\n", WEXITSTATUS(status));
        *retry = need_retry;
        return OG_ERROR;
    }
    printf("[ogbackup]%s execute success and exit with: %d\n", "oGRAC backup", WEXITSTATUS((unsigned int)status));
    return OG_SUCCESS;
}

status_t ogbak_do_backup_ograc(ogbak_param_t* ogbak_param, bool32 *retry)
{
    char *og_params[OGBACKUP_MAX_PARAMETER_CNT] = {0};
    status_t status = fill_params_for_ograc_backup(ogbak_param, og_params);
    if (status != OG_SUCCESS) {
        printf("[ogbackup]fill_params_for_ograc_backup failed!\n");
        return OG_ERROR;
    }
    char *ogsql_binary_path = NULL;
    if (get_ogsql_binary_path(&ogsql_binary_path) != OG_SUCCESS) {
        CM_FREE_PTR(og_params[OGSQL_STATEMENT_INDEX]);
        printf("[ogbackup]get_ogsql_binary_path failed!\n");
        return OG_ERROR;
    }
    status = ogbak_do_ogsql_backup(ogsql_binary_path, og_params, retry,
        ogbak_param->password_file.str != NULL ? OG_TRUE : OG_FALSE);
    // free space of heap
    CM_FREE_PTR(og_params[OGSQL_STATEMENT_INDEX]);
    CM_FREE_PTR(ogsql_binary_path);
    if (status != OG_SUCCESS) {
        printf("[ogbackup]oGRAC data files backup failed!\n");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static inline void ogbak_hide_password(char* password)
{
    while (*password) {
        *password++ = 'x';
    }
}

status_t ogbak_do_backup(ogbak_param_t* ogbak_param)
{
    if (ogbak_param->password.str != NULL && ogbak_param->password_file.str != NULL) {
        printf("[ogbackup]online backup encryption accepts --password-file only; do not combine it with --password\n");
        free_input_params(ogbak_param);
        return OG_ERROR;
    }
    if (ogbak_param->password_file.len >= OG_MAX_FILE_PATH_LENGH ||
        ogbak_load_password_file(ogbak_param) != OG_SUCCESS) {
        free_input_params(ogbak_param);
        return OG_ERROR;
    }
    if (check_common_params(ogbak_param) != OG_SUCCESS) {
        return OG_ERROR;
    }

    uint32 retry_num = 0;
    while (retry_num < OGBAK_BACKUP_RETRY_MAX_NUM) {
        bool32 retry = OG_FALSE;
        if (ogbak_check_data_dir(ogbak_param->target_dir.str) != OG_SUCCESS) {
            printf("[ogbackup]check datadir is empty failed!\n");
            break;
        }

        if (ogbak_do_backup_ograc(ogbak_param, &retry) == OG_SUCCESS) {
            printf("[ogbackup]ograc data files backup success\n");
            free_input_params(ogbak_param);
            return OG_SUCCESS;
        }
        if (retry != OG_TRUE || retry_num + 1 >= OGBAK_BACKUP_RETRY_MAX_NUM ||
            ogbak_check_ogsql_online(OGBAK_BACKUP_CECHK_ONLINE_TIME) != OG_SUCCESS) {
            break;
        }
        printf("[ogbackup]call ogbak_do_backup_ograc failed, clear targer dir and retry again!\n");
        if (ogbak_clear_data_dir(ogbak_param->target_dir.str, ogbak_param->target_dir.str) != OG_SUCCESS) {
            printf("[ogbackup]clear targer dir %s failed for backup retry!\n", ogbak_param->target_dir.str);
            break;
        }
        retry_num++;
    };
    free_input_params(ogbak_param);
    printf("[ogbackup]ograc backup execute failed!\n");
    return OG_ERROR;
}

status_t ogbak_parse_backup_args(int32 argc, char** argv, ogbak_param_t* ogbak_param)
{
    int opt_s;
    int opt_index;
    optind = 1;
    while (optind < argc) {
        OG_RETURN_IFERR(check_input_params(argv[optind]));
        opt_s = getopt_long(argc, argv, OGBAK_SHORT_OPTION_EXP, ogbak_backup_options, &opt_index);
        if (opt_s == OGBAK_PARSE_OPTION_ERR) {
            break;
        }
        switch (opt_s) {
            case OGBAK_PARSE_OPTION_COMMON:
                break;
            case OGBAK_SHORT_OPTION_TARGET_DIR:
                OG_RETURN_IFERR(ogbak_parse_single_arg(optarg, &ogbak_param->target_dir));
                break;
            case OGBAK_SHORT_OPTION_USER:
                OG_RETURN_IFERR(ogbak_parse_single_arg(optarg, &ogbak_param->user));
                break;
            case OGBAK_SHORT_OPTION_PASSWORD:
                OG_RETURN_IFERR(ogbak_parse_single_arg(optarg, &ogbak_param->password));
                ogbak_hide_password(optarg);
                break;
            case OGBAK_PARSE_OPTION_PASSWORD_FILE:
                OG_RETURN_IFERR(ogbak_parse_single_arg(optarg, &ogbak_param->password_file));
                break;
            case OGBAK_SHORT_OPTION_HOST:
                OG_RETURN_IFERR(ogbak_parse_single_arg(optarg, &ogbak_param->host));
                break;
            case OGBAK_SHORT_OPTION_PORT:
                OG_RETURN_IFERR(ogbak_parse_single_arg(optarg, &ogbak_param->port));
                break;
            case OGBAK_SHORT_OPTION_DEFAULTS_FILE:
                OG_RETURN_IFERR(ogbak_parse_single_arg(optarg, &ogbak_param->defaults_file));
                break;
            case OGBAK_SHORT_OPTION_SOCKET:
                OG_RETURN_IFERR(ogbak_parse_single_arg(optarg, &ogbak_param->socket));
                break;
            case OGBAK_SHORT_OPTION_DATA_DIR:
                OG_RETURN_IFERR(ogbak_parse_single_arg(optarg, &ogbak_param->data_dir));
                break;
            case OGBAK_SHORT_OPTION_INCREMENTAL:
                ogbak_param->is_incremental = OG_TRUE;
                break;
            case OGBAK_SHORT_OPTION_INCREMENTAL_CUMULATIVE:
                ogbak_param->is_incremental_cumulative = OG_TRUE;
                break;
            case OGBAK_SHORT_OPTION_DATABASES_EXCLUDE:
                OG_RETURN_IFERR(ogbak_parse_single_arg(optarg, &ogbak_param->databases_exclude));
                break;
            case OGBAK_SHORT_OPTION_PARALLEL:
                OG_RETURN_IFERR(ogbak_parse_single_arg(optarg, &ogbak_param->parallelism));
                break;
            case OGBAK_SHORT_OPTION_COMPRESS:
                OG_RETURN_IFERR(ogbak_parse_single_arg(optarg, &ogbak_param->compress_algo));
                break;
            case OGBAK_SHORT_OPTION_BUFFER:
                OG_RETURN_IFERR(ogbak_parse_single_arg(optarg, &ogbak_param->buffer_size));
                break;
            case OGBAK_SHORT_OPTION_SKIP_BADBLOCK:
                ogbak_param->skip_badblock = OG_TRUE;
                break;
            case OGBAK_SHORT_OPTION_UNRECOGNIZED:
            case OGBAK_SHORT_OPTION_NO_ARG:
                printf("[ogbackup]Parse option arguments of backup error!\n");
                return OG_ERROR;
            default:
                break;
        }
    }
    return OG_SUCCESS;
}

ogbak_cmd_t *ogbak_generate_backup_cmd(void)
{
    ogbak_cmd_t* ogbak_cmd = (ogbak_cmd_t*)malloc(sizeof(ogbak_cmd_t));
    if (ogbak_cmd == NULL) {
        printf("[ogbackup]failed to malloc memory for backup ogbak_cmd!\n");
        return (ogbak_cmd_t *)NULL;
    }
    printf("[ogbackup]process ogbak_generate_backup_cmd\n");
    ogbak_cmd->do_exec = ogbak_do_backup;
    ogbak_cmd->parse_args = ogbak_parse_backup_args;
    return ogbak_cmd;
};
