#!/usr/bin/env python3
# Copyright (c) 2026 Huawei Technologies Co., Ltd.
# oGRAC is licensed under Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#          http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
# EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
# MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.

import os
import json
import sys
from pathlib import Path

_CUR_DIR = os.path.dirname(os.path.abspath(__file__))
_INSPECTION_DIR = os.path.abspath(os.path.join(_CUR_DIR, "../.."))
sys.path.insert(0, _INSPECTION_DIR)

from log_tool import setup
from common_func import _exec_popen


def parse_cmd_result(cmd_res):
    keys = ['RESOURCE_NAME', 'RESOURCE_TYPE', 'RESOURCE_GROUP_NAME', 'START_TIMEOUT(ms)', 'STOP_TIMEOUT(ms)',
    'CHECK_TIMEOUT(ms)', 'CHECK_INTERVAL(ms)', 'HB_TIMEOUT(ms)']
    values = cmd_res.split()
    stat_json = {}
    for (idx, key) in enumerate(keys):
        stat_json[key] = values[idx]
    res = True
    res_type = (stat_json.get('RESOURCE_TYPE') or '').upper()
    res_name = (stat_json.get('RESOURCE_NAME') or '').lower()
    vip_res = res_type in ('VIP', 'SCANVIP') or res_name.startswith('vip') or res_name.startswith('scanvip')
    expect_hb = '5000' if vip_res else '10000'
    if stat_json.get('HB_TIMEOUT(ms)') != expect_hb:
        res = False
    return (res)


def fetch_cms_hbtime(logger):
    logger.info("cms res check start!")
    cmd = 'source ~/.bashrc && cms res -list | tail -n +2'
    ret_code, output, stderr = _exec_popen(cmd)
    output = output.split('\n')
    if ret_code:
        logger.error("get cms res failed, std_err: %s", stderr)
    result_json = {}
    result_json['data'] = {}
    result_json["error"] = {}
    result_json["error"]["code"] = 0
    result_json["error"]["description"] = ""
    if len(output) < 1:
        result_json["error"]["code"] = -1
        result_json["error"]["description"] = "cms res check error!"
        logger.error("cms res check error!")
        return (result_json)
    res = True
    for cmd_res in output:
        if cmd_res.strip() and not parse_cmd_result(cmd_res):
            res = False
    if res:
        result_json['data']["RESULT"] = 'HB_TIMEOUT is 5 seconds for VIP/SCAN and 10 seconds for others'
    else:
        result_json["error"]["code"] = -1
        result_json['error']["description"] = '[WAR]: HB_TIMEOUT mismatch'
        result_json['data']["RESULT"] = output
    logger.info("cms res check succ!")
    return (result_json)


def fetch_cls_stat():
    ograc_log = setup('ograc')
    if(os.getuid() == 0):
        ograc_log.error("Cannot use root user for this operation!")
        sys.exit(1)
    (result_json) = fetch_cms_hbtime(ograc_log)
    return json.dumps(result_json, indent=1)


if __name__ == '__main__':
    print(fetch_cls_stat())
