<!--
Copyright (c) 2026 Huawei Technologies Co., Ltd.
oGRAC is licensed under Mulan PSL v2.
You can use this software according to the terms and conditions of the Mulan PSL v2.
You may obtain a copy of Mulan PSL v2 at:
         http://license.coscl.org.cn/MulanPSL2
THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
See the Mulan PSL v2 for more details.
-->

# ograc_sim.sh 使用说明

单机用 LIO（tcm_loop + fileio）模拟支持 SCSI-3 PR 的共享 LUN，在单个 `--privileged` 容器内跑双节点 oGRAC；同机可多集群（在多容器内）并存。

> **真实 PR 语义**：每个 LUN 建 2 个 loopback target（node0/node1 各一个 WWN、各自 nexus）指向
> **同一个** fileio backstore。LIO 的 PR 状态（key 列表 / reservation holder）挂在 se_device 上，
> 注册按 I_T nexus 区分，因此两节点能各自注册 key 并存，kick 节点时 `PREEMPT` 会真实摘除对方
> 注册并把 reservation 转移给幸存节点（等价真实 SAN 双机单 LUN）。

入口：`docker/lun-sim/ograc_sim.sh`（配套 `Dockerfile`）

> **必须用 bash**：`sudo bash docker/lun-sim/ograc_sim.sh ...`（不要用 `sh`）。

---

## 1. 架构简述

```
宿主机: LIO fileio + tcm_loop → /dev/sdX（每实例 8 块：每 LUN 双路径）
  ├─ node0 路径（WWN 01..04）: /dev/sdX 前 4 个 → vg1/vg2/vg3/gcc
  └─ node1 路径（WWN 05..08）: /dev/sdX 后 4 个 → vg1/vg2/vg3/gcc（同一 backstore）

容器 ograc-sim-<INSTANCE_ID>  (--privileged --network=host)
  挂载: 源码、install、dbdata/dbdata1、LUN 块设备
  ├─ node0: CMS / DSS / ogracd
  └─ node1: CMS / DSS / ogracd
```

备集群实例可在创建时选择实际节点数：`create standby`（默认 1 个节点）、
`create standby 1` 或 `create standby 2`；也可使用 `create standby --nodes 2`。
主集群始终按双节点部署，节点数会写入实例的 `instance.env`，后续 `install`、
`start`、`deploy`、`status` 和 `clean` 按实例配置执行。

- 镜像 `ograc:dev` 只含基础环境，**不含**二进制；编译与部署在容器启动后执行。
- 部署/编译用户：`${USER}_ograc`（如 `zhangzq_ograc`）；运行用户：`ograc`。
- 两节点各自绑定自己的路径（dss_inst 的 dev_list 分开），PR 注册分别走各自的 I_T nexus。
- 若宿主机启用了 multipathd：两条路径 WWID 相同会被聚合，必须先停用或 blacklist。

### 验证真实 PR（可选）

```bash
# 双节点注册并存（同一 se_device 上两个 I_T nexus 各持一个 key）
sg_persist -d /dev/<node0路径> --in --read-keys
sg_persist -d /dev/<node1路径> --in --read-keys
sg_persist -d /dev/<node1路径> --in --read-reservation

# 手工模拟 kick：node1 用自己 key PREEMPT node0 的 key（DSS rk=节点号）
sg_persist -d /dev/<node1路径> --out --preempt --param-rk=1 --param-sark=0 --prout-type=6
```

`start` 时 `_start_dss` 会先 `unreghl/reghl` 刷新本节点注册；CMS 仲裁后由幸存节点
`dsscmd kickh` 发起真实 PREEMPT，被踢节点失去 reservation 后 I/O 失败退出。

---

## 2. 环境要求

- 内核模块：`target_core_mod`、`target_core_file`、`tcm_loop`；configfs 已挂载
- Docker + sudo；`sg3_utils`
- 宿主机有 `package/*.tgz`；三方库优先使用当前源码目录下匹配当前系统版本的 `openGauss-third_party_binarylibs_*`，不存在时脚本会按 openEuler 版本自动下载

---

## 3. 实例与选中方式


| 概念          | 说明                                                                         |
| ----------- | -------------------------------------------------------------------------- |
| INSTANCE_ID | `{user}_{mmddHHMM}`，`create` 时生成                                           |
| 目录          | `/home/$USER/ogracsim/<ID>/{install,dbdata,dbdata1,lundisks,instance.env}` |
| 容器          | `ograc-sim-<ID>`                                                           |
| 默认          | `/home/$USER/ogracsim/.current`                                            |


选实例：`-i ID` → 环境变量 `INSTANCE_ID` → `.current`。

资源按 slot 隔离（端口 `base+slot*100` 等）。slot0：CMS 18520/18521、ograc 19300/19301；slot1：18620/18621、19400/19401。

### 命令执行位置


| 类别  | 命令                                                                                            | 必须在哪执行              | 说明                                          |
| --- | --------------------------------------------------------------------------------------------- | ------------------- | ------------------------------------------- |
| 环境类 | `create` `rebuild` `enter` `ct-list` `ct-start` `ct-stop` `ct-status` `ct-clean`              | **仅宿主机 + sudo**     | 操作 LIO / Docker / 实例目录；容器内执行会报错退出           |
| 集群类 | `init` `make` `install` `start` `stop` `restart` `clean` `status` `sql` `verify` `log` `info` | **容器内**，或 **宿主机转发** | 实际工作在容器里；宿主机调用时脚本 `docker exec` 注入实例环境后再跑自身 |


推荐日常在**宿主机**统一调用（与下文示例一致）：

```bash
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> <command>
```

也可先进容器再跑集群命令（容器内无需 sudo）：

```bash
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> enter
# 容器内：
bash docker/lun-sim/ograc_sim.sh init|make|install|start|...
```

SQL 交互登录（`install`/`start` 后可用）：

```bash
# 容器内切到 ograc 用户
su - ograc
login1          # 节点1 (node0)
login2          # 节点2 (node1)
ogsql           # 同 login1
```

或宿主机 / 容器 root：`sudo bash docker/lun-sim/ograc_sim.sh -i <ID> login1`

源码在容器内的挂载路径以 create 日志中的 `CODE_MOUNT` 为准（工作目录通常已切到源码根）。

---

## 4. 单集群快速路径

以下均在**宿主机**执行（环境类必须在宿主机；集群类由脚本转发进容器）：

```bash
cd /path/to/oGRAC

# 1. 新建实例（LUN + 镜像 + 容器）— 仅宿主机
sudo bash docker/lun-sim/ograc_sim.sh create
# 记下 INSTANCE_ID；也可用 ct-list / .current
# Dockerfile 变更后需：FORCE_REBUILD=1 sudo bash docker/lun-sim/ograc_sim.sh rebuild

# 2. 编译（镜像不含二进制）— 宿主机转发 / 或容器内直接跑
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> init     # 首次装依赖
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> make debug    # 全量 Debug 编译并生成 Debug package
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> make release  # 全量 Release 编译并生成 Release package
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> make         # 使用上次类型；debug 增量，release 全量

# 3. 部署 + 启动 + 验证 — 宿主机转发 / 或容器内直接跑
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> install       # 按上次编译类型选择 package
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> install debug # 显式安装 Debug package
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> start    # 首次含建库，约 5–12 分钟
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> verify
```

Debug 和 Release package 可以同时保留在 `package/` 中；脚本会按最近一次成功编译类型选择，
也可以在 `install` 后显式指定 `debug` 或 `release`，不会再按文件名排序后盲选。

---

## 5. 双集群同机

两实例共享挂载源码，**编译一次即可**；`install` / `start` 按实例分别做。SGA 由配置固定（默认 DATA=8G 等），内存充足时可两套同时 OPEN。下列命令均在**宿主机**执行。

```bash
sudo bash docker/lun-sim/ograc_sim.sh ct-clean --all   # 需要干净环境时（仅宿主机）

sudo bash docker/lun-sim/ograc_sim.sh create           # → ID1
sudo bash docker/lun-sim/ograc_sim.sh create           # → ID2

sudo bash docker/lun-sim/ograc_sim.sh -i ID1 init
sudo bash docker/lun-sim/ograc_sim.sh -i ID1 make
sudo bash docker/lun-sim/ograc_sim.sh -i ID1 install
sudo bash docker/lun-sim/ograc_sim.sh -i ID2 install   # 串行 install

# 建议串行建库，再建完后两套同时保持运行
sudo bash docker/lun-sim/ograc_sim.sh -i ID1 start
sudo bash docker/lun-sim/ograc_sim.sh -i ID2 start

sudo bash docker/lun-sim/ograc_sim.sh -i ID1 verify
sudo bash docker/lun-sim/ograc_sim.sh -i ID2 verify
```

确认并存：`ss -lntp | grep -E '1852|1862|1930|1940'` 应有 8 个监听。

---

## 6. 日常运维

下列均可在**宿主机**执行（`ct-`* / `enter` 仅宿主机；其余为转发进容器）：

```bash
sudo bash docker/lun-sim/ograc_sim.sh ct-list            # 仅宿主机
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> status     # 转发
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> stop
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> restart
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> sql 0 "SELECT 1;"
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> login1   # 交互 SQL 节点1
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> login2   # 交互 SQL 节点2
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> log 0 80
sudo bash docker/lun-sim/ograc_sim.sh enter              # 仅宿主机：进 .current 容器
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> ct-clean   # 仅宿主机：只清该实例
sudo bash docker/lun-sim/ograc_sim.sh ct-clean --all     # 仅宿主机：清全部
```

---

## 6.5 TPCC 压测

先在宿主机准备 TPCC 工具源码目录，然后把它交给当前实例：

```bash
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> tpcc-init /path/to/tpcc
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> tpcc-load
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> tpcc-run
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> tpcc-status
sudo bash docker/lun-sim/ograc_sim.sh -i <ID> tpcc-stop
```

参数含义：
- `tpcc-load [WH] [N] [LW]`：加载数据，`WH` 为 warehouse 数，`N` 为 node_id，`LW` 为 `loadWorkers`；默认 `10 0`，不传 `LW` 时保留配置文件已有值
- `tpcc-run [WH] [C] [M] [N]`：BenchmarkSQL 前台执行 `./runBenchmark.sh props.ograc`，`C` 为并发数，`M` 为 `props.ograc` 的 `runMins`，`N` 为 node_id；`WH` 和 `C` 默认都是 `10`
- `tpcc-init` 会创建/重置 `TPCC` 用户并授权，默认密码 `Huawei@123`
- BenchmarkSQL 会在 `tpcc-init` / `tpcc-load` / `tpcc-run` 时刷新 `run/props_build.ograc` 和 `run/props.ograc`
- `props_build.ograc` 默认连接 `jdbc:oGRAC://127.0.0.1:${NODE0_OGRAC_PORT},127.0.0.1:${NODE1_OGRAC_PORT}`
- `props.ograc` 默认连接 `jdbc:oGRAC://127.0.0.1:${NODE0_OGRAC_PORT},127.0.0.1:${NODE1_OGRAC_PORT}?autoBalance=roundrobin`
- `props_build.ograc` 写入前会强制去掉 `?` 及其后面的参数
- 可用环境变量覆盖 `TPCC_DB`、`TPCC_USER`、`TPCC_PASSWORD`、`TPCC_NODE0_IP`、`TPCC_NODE1_IP`、`TPCC_JDBC_CONN`、`TPCC_JDBC_CONN_BUILD`、`TPCC_JDBC_CONN_RUN`、`TPCC_PROPS_BUILD`、`TPCC_PROPS_RUN`、`TPCC_LOAD_WORKERS`
- `TPCC_LOAD_WORKERS` 或 `tpcc-load` 第三个参数只在显式设置时覆盖配置文件
- 默认不设置 HBA 白名单；如 JDBC 报 IP/HBA 拒绝，可加 `TPCC_SETUP_HBA=1`
- `/home/...` 下的 TPCC 目录会直接在容器内复用；其他路径会复制/解压到当前实例的 `tpcc/src`

脚本会识别 BenchmarkSQL、`tpcc_load/tpcc_start`，或自定义 `load.sh`/`run.sh`。

---

## 7. 命令速查


| 命令                            | 作用                   | 执行位置       |
| ----------------------------- | -------------------- | ---------- |
| `create` / `create standby [1\|2]` | 新建实例；备集群可选择实际节点数 | 仅宿主机       |
| `rebuild`                     | 强制重建镜像并重启当前实例容器      | 仅宿主机       |
| `enter`                       | 进入容器 shell           | 仅宿主机       |
| `ct-list`                     | 列出全部实例与端口            | 仅宿主机       |
| `ct-start` / `ct-stop`        | 启停容器（不启停集群进程）        | 仅宿主机       |
| `ct-status`                   | 宿主机侧实例状态             | 仅宿主机       |
| `ct-clean` / `ct-clean --all` | 清理实例 LUN / 目录 / 容器   | 仅宿主机       |
| `init`                        | 装编译依赖、检查三方库          | 容器内，或宿主机转发 |
| `make [debug|release]` / `make rebuild [debug|release]` | 指定类型编译并生成对应 package；不指定类型时沿用上次类型 | 容器内，或宿主机转发 |
| `install [debug|release]`    | 按类型选择 package，解压并部署双节点 | 容器内，或宿主机转发 |
| `start` / `stop` / `restart`  | 启停双节点                | 容器内，或宿主机转发 |
| `clean`                       | 清理集群部署产物（不拆宿主机 LUN）  | 容器内，或宿主机转发 |
| `status` / `info` / `log`     | 状态与日志                | 容器内，或宿主机转发 |
| `sql` / `verify`              | SQL / 双节点写入校验        | 容器内，或宿主机转发 |
| `login1` / `login2`           | 交互 ogsql（节点1 / 节点2）  | 容器内，或宿主机转发 |


---

## 8. 配置与调参

- **LUN 大小**：默认每盘 200G 稀疏文件；创建前可设 `LUN_SIZE=100G`。
- **SGA**：`auto_tune=0`，固定值在 `kernel_parameters`（由主脚本的 `gen_config()` 直接生成）。默认 DATA=8G、TEMP=4G、SHARED=4G 等；改大小需修改 `gen_config()` 后重新 `install`。
- **镜像重建**：改 Dockerfile 后执行 `FORCE_REBUILD=1 ... rebuild` 或 `create` 时带 `FORCE_REBUILD=1`。

---

## 9. 常见问题


| 现象                                 | 处理                                                                               |
| ---------------------------------- | -------------------------------------------------------------------------------- |
| `sh` 报 `syntax error near '<'`     | 改用 `sudo bash .../ograc_sim.sh`                                                  |
| CMS `disk_lock timeout`（异常 stop 后） | 对本实例 GCC LUN 清头 + 容器内 `cms gcc -reset -f`，再补 `node -add` / `res -add`，然后 `start` |
| LUN 残留 PR                          | `sg_persist --out --clear ...`；或 `ct-clean`                                      |
| 旧实例（4 设备单 target）kick 不生效 | 旧实例无独立 I_T nexus，无法真实 PREEMPT；`ct-clean` 后重新 `create` 即可获得双 target 拓扑 |
| `db_create_status=done` 但缺数据目录     | `clean && install && start`                                                      |
| 端口冲突                               | `ct-list` 看 slot；勿手改未同步的 `instance.env`                                          |
| install 缺 package / 类型不匹配       | 确保宿主机 `package/*.tgz` 已挂载；Debug/Release 共存时显式执行 `install debug` 或 `install release` |


---


---

## 9.5 开发验证

统一使用 `docker/lun-sim/ograc_sim.sh` 管理开发环境，无需额外批量部署或测试脚本。

1. 执行 `create`，记录输出的主集群实例 ID；使用 `-i <主集群ID>` 依次执行 `install`、`start`、`verify`。
2. 执行 `create standby 2`，记录输出的备集群实例 ID；使用 `-i <备集群ID>` 依次执行 `install`、`standby-start`、`standby-build`、`verify-build`。
3. 在需要负载验证时，对主集群执行 `tpcc-init <源码目录>`、`tpcc-load`、`tpcc-run`。
4. 对指定实例执行 `stop` 或 `ct-clean`，按需停止或清理环境。

说明：

- 模拟部署显式设置 `DTC_CKPT_NOTIFY_TASK_RATIO`、`DTC_CLEAN_EDP_TASK_RATIO`、
  `DTC_TXN_INFO_TASK_RATIO` 为 `0.125`，使 `DTC_TASK_NUM=16` 时各专用组都有线程；
  内核按原有比例分配，不再全局补齐线程数。
- 模拟部署在各节点 CMS 的 `cms/cfg/cms.ini` 中写入
  `_CMS_SKIP_VOTE_RECONNECT = TRUE`，保留 GCC 投票期间已建立的 MES 连接。
  可用 `CMS_SKIP_VOTE_RECONNECT=FALSE` 恢复重连。该参数默认 `FALSE`、重启 CMS 生效；
  物理机双集群需在主备所有节点的 CMS 配置文件中显式配置 `TRUE`。
- 模拟环境宿主盘偏紧时，CMS 磁盘只读保护阈值默认放宽到 95%
  （`fix_dual_node_config` 写入实例 cms.ini 的 `_DISK_USAGE_THRESHOLD`，
  环境变量 `CMS_DISK_THRESHOLD` 可覆盖）。
- `start`/`standby-start` 会自动 `do_deploy`，把当前构建的 `ogracd`、
  `cms`（含匹配的 `libogprotocol.so`/`libogcommon.so`）与 `ogsql` 客户端
  原子替换到实例，保证主/备集群二进制一致，避免 connector package 自带
  旧 cms 启动失败、旧 ogsql 缺少新客户端功能。

## 10. 相关路径


| 路径                                      | 说明                           |
| --------------------------------------- | ---------------------------- |
| `docker/lun-sim/ograc_sim.sh`           | 统一入口                         |
| `docker/lun-sim/Dockerfile`             | 镜像 `ograc:dev`（仅基础环境）        |
| `package/*.tgz`                         | 部署包；`install` 时解压到容器 `/data` |
| `/home/$USER/ogracsim/<ID>/`            | 实例数据与配置                      |
| `/home/$USER/ogracsim/.current`         | 默认实例 ID                      |

### 双集群配置开关

主、备两侧每个实例在首次 BUILD 前配置 `ENABLE_DUAL_CLUSTER = TRUE`，参数默认 FALSE，实例重启后生效。
部署脚本在生成或校正两侧节点配置时写入 TRUE。已有双集群升级时，在各实例首次启动新版本前补齐配置。
普通集群转为双集群时，先配置主集群所有节点并重启生效，再启动已配置该参数的备集群并执行 BUILD。
switchover、failover、断链和节点故障期间保持 TRUE。正式解除双集群关系且恢复、切换和远程复制清理完成后，
转为独立运行的集群各实例可以设为 FALSE，并重启生效。

当前实现已接入 BUILD、复制、回放、检查点和切换的主要入口。CRC 格式与校验按当前公共实现保留，后续单独处理。
完整 Linux 编译及真实双集群的 BUILD、切换和故障恢复仍需集成验收。
