# Copyright (c) 2026 Huawei Technologies Co., Ltd.
# oGRAC is licensed under Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#          http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
# EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
# MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.
# -------------------------------------------------------------------------

FROM openeuler/openeuler:20.03-lts-sp1

# 基础运维 + 开发常用工具（vim/git 等）
RUN yum install -y \
        sg3_utils iproute procps-ng python3 net-tools bind-utils \
        iputils chrpath util-linux libaio numactl \
        vim-enhanced git less which sudo tar gzip wget curl \
        findutils diffutils patch rsync lsof tree gdb \
        bash-completion passwd shadow-utils \
    && yum clean all

RUN mkdir -p /data

WORKDIR /data

CMD ["sleep", "infinity"]
