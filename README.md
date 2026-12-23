简体中文 | [English](./README_EN.md)

## 什么是oGRAC

oGRAC是openGauss社区经过多年的技术沉淀和探索，秉承着做最具创新力的技术根社区的精神，以做高性能、高安全、高可用、高智能的满足客户诉求的数据库为初心，在架构、事务、优化器和存储引擎上从零自主创新，打造的业界首个开源的多主关系型数据库。

RAC是“Real Application Clusters”的缩写，是集中式数据库的一种典型架构，一般采用了存算分离的架构，计算任务在各个节点上执行，存储节点通过共享的集中式存储来实现。RAC架构下集群具备强一致的应用透明多写能力，用户可以像使用单机数据库使用集群；同时提供了集群的高可用能力，只要有任一存活节点，集群仍可提供正常的服务。

oGRAC使用存算分离架构，实现计算、内存、存储三层池化。通过全局分布式缓存技术、分布式MVCC、分布式锁、多主集群高可用等关键技术，支持集群多读多写能力。

## oGRAC架构

oGRAC主要由五个主要部分组成：

-   CMS（Cluster Manager Service）: 负责集群管理。
-   SQL引擎：oGRAC的SQL引擎通过基于规则的查询重写和基于代价的物理优化生成最优的执行计划。
-   存储引擎：oGRAC存储引擎是基于共享存储的支持多主的存储引擎，各个节点在架构上对等，从任何一个节点都可以对数据库做DDL/DML/DCL等操作。任何一个节点做的修改，其他节点都可以看到满足其事务一致性的数据，所有计算节点共享和读写存储上同一份用户数据。
-   DSS（Distribute Storage Service）：分布式存储服务，给数据库提供统一的底层存储接口，向下管理不同类型的存储形态，支持集中式和分布式存储。
-   工具：包括备份恢复工具、运维管理工具等。

更详细的oGRAC架构介绍，请参考[架构描述](https://docs.opengauss.org/zh/docs/latest/ograc/about_ograc/product_architecture/architecture_description.html)。

## 工程说明

-   编程语言：C
-   编译工程：cmake或make，建议使用cmake
-   解析器生成依赖：GNU Bison **3.6.4 或更高版本**。SQL/PL 文法使用 `parse.error custom` 和 LAC。`sh build/local_install.sh prepare` 与开发构建 Dockerfile 共用 `build/prepare_bison.sh`：复用兼容版本，缺失或版本过低时下载并校验 GNU Bison 3.6.4，安装到 `/usr/local`。CMake 默认优先查找 `/usr/local/bin/bison`，保留最低版本检查；显式指定或缓存的 `BISON_EXECUTABLE` 优先。本要求同时适用于单节点和双节点制包，已编译数据库包的安装不依赖 Bison。
-   目录说明：

|目录名称   | 说明  |
|---|---|
|build | 编译构建oGRAC数据库的脚本 |
|og_om | 安装部署脚本。|
|docker | 构建、启动oGRAC容器镜像的相关脚本。|
|library | 编译oGRAC需要的一些三方库头文件。|
|pkg | oGRAC源代码目录，子目录代表不同的功能模块。|

## 自动化验证速览（AI/CI）

本仓库从零到完成验证只需三条命令，预期总耗时 25 分钟以内：

```shell
# 1. 构建开发镜像（默认从国内镜像源拉取基础镜像，可用 --build-arg BASE_IMAGE 覆盖），约 2-6 分钟
docker build -f docker/Dockerfile_ARM64 -t ograc-dev .
docker run -d --privileged --network=host --shm-size=16g --name ograc-dev \
  -v "$(pwd)":/home/regress/ogracKernel -v "$(dirname "$(pwd)")/ograc_data":/home/regress/ograc_data ograc-dev

# 2. 容器内一体化构建（主程序+安装包+og_regress），约 6-7 分钟
docker exec ograc-dev sh -c 'cd /home/regress/ogracKernel/build && sh Makefile.sh make_ograc_pkg_test'

# 3. 仓库根目录跑 smoke 精简用例集（自动 安装→回归→卸载），约 2 分钟
#    注意：不要对整个仓库 chmod -R 777（含构建产物和第三方源码，数万文件会超时）；
#    只需放开回归要写的目录和脚本执行权限
docker exec ograc-dev sh -c 'cd /home/regress/ogracKernel && chmod -R 777 output pkg/test/og_regress && find CI -name "*.sh" -exec chmod +x {} + && bash CI/build/script/run_ograc_test.sh smoke'
```

前置：`git submodule update --init --depth 1 open_source`（构建依赖）。宿主机挂载的 `ograc_data` 目录保持为空即可（install.py 要求该目录干净，回归脚本运行前会自动清空其内容，不要在里面预建 `data/`、`gcc_home/` 等子目录，否则安装会报 `File exists` 失败）。详细步骤与失败清理见下文「单节点编译部署指南」和「单元测试」章节。

## 单节点编译部署指南

请注意，单节点模式仅用于个人开发验证，不适用于生产环境。单节点不包含 DMS/DSS 等双节点组件能力，不支持多写，也无法平滑扩展为双节点集群。

> * 单节点模式仅支持单实例运行
> * 不包含 `DMS`、`DSS` 等双节点组件能力
> * 不支持多写场景，也无法在当前环境基础上平滑扩展为多节点集群
> * 仅建议用于开发、调试和问题定位

1. 环境准备

- 当前安装目录限制为 `/home/` 下，需保证有足够空间（至少 20580 MB）
- 操作系统仅支持英文语言环境，否则会影响数据库启动
- 数据库可独占内存需满足 16 GB

2. 系统初始化

    执行以下命令完成相关配置：

    ```shell
    setenforce 0
    sed -i 's/^SELINUX=.*/SELINUX=disabled/' /etc/selinux/config
    systemctl stop firewalld
    systemctl disable firewalld
    ```

    > * `setenforce 0`：临时关闭 SELinux 强制策略
    > * 修改 `/etc/selinux/config` 可保证系统重启后仍保持关闭状态
    > * 防火墙关闭后，请确保当前环境为可信内网或本地环境

3. 创建目录与用户

    建议使用独立的系统用户进行 oGRAC 安装和运行：

    ```shell
    mkdir -p [compile_path]
    useradd [user_name]
    passwd [user_password]
    # 建议进行权限设置，否则会出现 install 阶段权限不足的报错
    chmod -R 777 [compile_path]
    ```

    > * `[compile_path]` 为源码下载、编译及安装的统一工作目录。
    > * `[user_name]`：建议专用于 oGRAC 的系统运行用户

4. 安装系统依赖

    ```shell
    yum install -y wget git python3 python3-devel iputils iproute unixODBC-devel unixODBC \
    lz4 lz4-devel patch xz flex unzip numactl-devel --skip-broken
    ```

    > * `python3 / python3-devel`：用于执行安装脚本和管理工具
    > * `iputils / iproute`：用于网络检测与 IP 配置
    > * `lz4`：用于数据压缩与解压，要求版本 >= 1.8.3
    > * `--skip-broken`：在依赖存在冲突时跳过异常包，避免中断安装

5. 源码获取与编译

    （1）拉取源码：

    ```shell
    cd [compile_path]
    git clone https://gitcode.com/opengauss/oGRAC.git
    ```

    > * **子模块初始化**：仓库使用 `open_source` 子模块提供构建依赖（googletest/protobuf/lz4/openssl/pcre 等），克隆后需执行 `git submodule update --init --depth 1 open_source`。
    > * **DSS 子模块说明**：仓库 `DSS` 目录为 gitlink，但 `.gitmodules` 中无 DSS 条目，直接 `git submodule update --init`（不带路径）会因 "No url found for submodule path DSS" 中断。**单节点构建默认 `DSSENABLED=FALSE`，不依赖 DSS 目录内容，只需单独初始化 `open_source` 即可**，无需处理 DSS。仅双节点构建才需要 DSS。

    （2）执行 prepare 阶段准备环境依赖：

    ```shell
    cd oGRAC/build
    sh local_install.sh prepare
    ```

    Bison 准备失败会终止 `prepare`，不会打印环境准备成功。若系统依赖已齐全，只需补齐 Bison，可在仓库根目录运行 `bash build/prepare_bison.sh`。无法访问下载站时，使用预先下载的官方源码包，脚本仍会校验固定 SHA-256：

    ```shell
    BISON_SOURCE_ARCHIVE=/path/to/bison-3.6.4.tar.xz bash build/prepare_bison.sh
    ```

    默认安装需要 `/usr/local` 写权限，不替换 `/usr/bin/bison`。可通过 `BISON_INSTALL_PREFIX` 指定其他安装目录，再在 CMake 配置时指定 `-DBISON_EXECUTABLE=/该目录/bin/bison`。如果已有 CMake 缓存仍指向旧版本，也应显式更新 `BISON_EXECUTABLE`；`bison --version` 显示的是当前 `PATH` 选中的版本。

    （3）如需编译 debug 版本，建议关闭保护虚拟内存选项：

    ```shell
    cd oGRAC/build
    sed -i 's/DUSE_PROTECT_VM=ON/DUSE_PROTECT_VM=OFF/g' Makefile.sh
    ```

    （4）编译：

    ```shell
    sh local_install.sh compile -b [release | debug]
    ```

    > * `[release | debug]`：指定编译模式，`release` 为默认值，`debug` 为调试模式
    > * 打包流程不生成回归工具 `og_regress`。要跑单元测试时，compile 成功后仍在 `build` 目录执行：

    ```shell
    source ./common.sh
    strip -N main "${OGRACDB_OUTPUT}/lib/libogserver.a"
    cd pkg/test/og_regress
    make -sj 8
    cd "${CODE_HOME_PATH}"
    ```

    然后按「单元测试」章节执行 smoke 精简用例集完成验证（不要加 `need_compile`）。

    > * **一体化验证（编译+单元测试+样例部署共用一次构建，推荐）**：若同时需要构建验证、单元测试与样例部署，可直接在 `build` 目录执行 `sh Makefile.sh make_ograc_pkg_test`（Debug+test 变体）。该命令一次性产出主程序 `ogracd/cms/ogsql`、安装包 `oGRAC-DATABASE-LINUX-64bit`（供 `local_install.sh install` 使用）以及回归工具 `og_regress`（供 smoke 测试使用），无需再单独 `make -sj 8`，也无需为单元测试额外编译一次 release。执行后在仓库根目录放开回归需要的目录权限（**不要对整个仓库 `chmod -R 777 .`**——此时仓库含构建产物和第三方源码，数万文件的递归 chmod 可能超时导致测试未执行），再运行 `bash CI/build/script/run_ograc_test.sh smoke`——它自动完成安装、SQL 用例验证与卸载，构建验证、单元测试、样例验证一次跑完，无需先执行「安装流程」。

6. 安装流程

    > **本节面向人工部署使用，不属于自动化验证流程。** 自动化验证**不要执行本节**：数据库安装、SQL 功能验证、卸载清理的完整闭环已由「单元测试」章节的 smoke 测试完成（其内部自动执行 安装 -> 回归用例 -> 卸载），执行结束后环境已还原。若在此基础上重复执行本节安装，会因残留数据/环境变量导致失败，需先按「测试后清理」章节清理。

    （1）执行安装脚本

    * 在 root 用户下，进入 `oGRAC/build` 目录
    * 使用安装脚本进行部署，并指定安装用户或者兼容性

    ```shell
    sh local_install.sh install -u [user_name]

    # sh local_install.sh install -u [user_name] -c A  # 新建兼容性为A的数据库
    ```

    该脚本将自动完成以下工作：

    * 校验运行环境和用户权限
    * 创建安装用户及 home 目录（如不存在）
    * 停止并清理历史残留进程与数据
    * 创建数据目录和日志目录

    当执行完成后，可以登录到 `-u` 指定的用户下，使用 `ogsql / as sysdba` 命令连接数据库，进行使用。

    > * 注意：`local_install.sh install` 安装的实例未执行回归初始化 SQL，不含 `SYS.DUAL` 等基线对象，`select ... from dual` 会报 OG-00843；快速验证可用无 FROM 的 SELECT（如 `select 1 as v1;`）
    > * **SSL 证书交互确认**：`ogsql` 首次连接启用了 SSL 的实例时会提示证书确认（`y/n`），在无 TTY 的自动化环境（CI、脚本、SSH 非交互）中会因等待输入而超时挂起。自动化场景请设置环境变量 `export OGSQL_SSL_QUIET=TRUE` 跳过该交互确认（与单元测试脚本 `CI/script/Dev_ograc_regress.sh` 用法一致），例如：
    ```shell
    su - [user_name] -c 'OGSQL_SSL_QUIET=TRUE ogsql sys/huawei@1234@127.0.0.1:1611 -c "select 1 as v1;"'
    ```

    当需要重启时，如果 `cms` 与 `ogracd` 均已停止，请先启动 `cms`，待其就绪后再启动数据库（一般正常情况下`cms res -stop db`只会停止`ogracd`）：

    ```shell
    cms server -start &
    /home/[user_name]/install/bin/ogracd -D /home/[user_name]/data &
    ```

    （2）卸载与清理

    如需重新部署或清理环境，可执行卸载脚本：

    ```shell
    sh local_install.sh clean -u [user_name]
    ```

    该操作会停止服务，并删除数据目录、安装目录及相关环境变量。

    > * 上述配置仅建议在调试环境中使用
    > * 调试完成后可恢复默认配置，避免影响系统行为

* 容器内编译测试请先看仓库 [docker/readme.md](docker/readme.md)。推荐命令：

    ```shell
    docker build -f docker/Dockerfile_ARM64 -t ograc-dev .
    mkdir -p "$(dirname "$(pwd)")/ograc_data"
    docker run -d --privileged --network=host --shm-size=16g \
      --name ograc-dev \
      -v "$(pwd)":/home/regress/ogracKernel \
      -v "$(dirname "$(pwd)")/ograc_data":/home/regress/ograc_data \
      ograc-dev
    ```

    `--shm-size` 建议至少 16g，且不超过宿主机物理内存（内存不足时不要按外链文档设置 128g）。完整步骤见 [docker/readme.md](docker/readme.md)。`sh docker/container.sh rundev` 是另一套入口（默认容器名 `cantian_dev-dev`，`--shm-size 10240M`），不要和上面的 `ograc-dev` 混用。

* 更多其他详情请参考[官方单节点安装指南](https://docs.opengauss.org/zh/docs/latest/ograc/installation_guide/single_node_guide/local_installation_on_a_single_node.html)。

* 容器部署单节点详情请参考[官方容器化单节点安装指南](https://docs.opengauss.org/zh/docs/latest/ograc/installation_guide/single_node_guide/containerized_single_node_installation.html)

* 两节点详情请参考[官方两节点编译指南](https://docs.opengauss.org/zh/docs/latest/ograc/installation_guide/two_nodes_guide/compiling_the_version_two_node.html)和[官方两节点安装指南](https://docs.opengauss.org/zh/docs/latest/ograc/installation_guide/two_nodes_guide/ograc_two_node_installation.html)。

## 单元测试

oGRAC 使用 SQL 回归测试验证基础功能，测试用例位于 `pkg/test/og_regress/`，如下操作步骤以单节点进行测试为例。**常规验证只跑 smoke 精简用例集**（28 个用例，分钟级完成，覆盖数据类型、DDL/DML、查询、索引、约束、视图、序列、PL/SQL、JSON、事务等核心功能）；全量回归（201 个用例，入口 `pkg/test/og_regress/do_all_test.sh`）耗时长，不属于常规验证流程，本章节不作说明，如需了解请见 `pkg/test/og_regress/README.md`。

### 1. 环境准备

运行简易测试前，请确保：

- 操作系统为 openEuler 20.03 / 22.03 / 24.03
- 当前用户为 **root**（脚本需要创建用户、安装 `lcov`、执行 `su` 切换等）
- 内存 ≥ 16 GB，磁盘可用空间 ≥ 50 GB
- 系统语言环境为英文（否则可能影响数据库启动）

### 2. 执行测试：smoke 精简用例集

前置条件：已执行过 `sh local_install.sh compile`，并已按「单节点编译部署指南」在 `build` 目录编好 `og_regress`（`make -sj 8`），当前用户为 root。满足后回到仓库根目录执行：

```shell
# 仓库根目录。容器内为 /home/regress/ogracKernel
# 只放开回归需要的目录权限，不要对整个仓库 chmod -R 777
# （含构建产物和第三方源码，数万文件的递归 chmod 会超时）
chmod -R 777 output pkg/test/og_regress
find CI -name "*.sh" -exec chmod +x {} +
bash CI/build/script/run_ograc_test.sh smoke
```

> * `smoke` 用例集定义在 `pkg/test/og_regress/og_schedule_smoke`，共 28 个用例，全部取自全量回归，排除了慢速及环境依赖型用例。
> * 脚本自动完成 **数据库安装 -> 回归用例 -> 卸载清理** 全流程，因此本步骤即同时覆盖样例/SQL 功能验证，执行结束后数据库已卸载、环境已还原，**验证流程到此结束，无需再执行任何独立的样例或安装步骤**。
> * 结果写入 `regress_output/test_result.txt`（`Test Result: Success` 为全部通过），失败用例的 diff 在 `pkg/test/og_regress/results/**/*.diff`，完整日志在 `/home/regress/og_regress/logs/regress_log`。smoke 失败通常说明构建有基础性问题，按「测试后清理」章节清理后排查。

### 3. 从未编译过时先编译再执行 smoke

smoke 依赖已编译的二进制（`output/bin`）和回归工具 `og_regress`，未编译环境不能直接跑测试。请先按「单节点编译部署指南」完成编译（推荐一体化入口 `sh Makefile.sh make_ograc_pkg_test`，一次产出主程序、安装包和 `og_regress`），然后回到本节第 2 步执行 smoke。

### 4. 关闭保护虚拟内存（debug 编译建议执行）

编译 debug 版本时，建议先关闭保护虚拟内存选项：

```shell
cd /home/regress/ogracKernel
sed -i 's+USE_PROTECT_VM=ON+USE_PROTECT_VM=OFF+' build/Makefile.sh
```

### 5. 查看结果

脚本执行完成后，最终会在控制台输出：

```
Test Result: ERROR     # 存在失败用例
Test Result: Success   # 全部通过
```

详细结果和日志位置：

| 文件/目录 | 说明 |
|---|---|
| `regress_output/test_result.txt` | 最终测试结果 |
| `pkg/test/og_regress/results/og_schedule_smoke.log` | 回归运行日志（含每个用例的 OK/FAILED 明细） |
| `pkg/test/og_regress/results/**/*.diff` | 失败用例的 diff 文件 |
| `/home/regress/og_regress/logs/regress_log` | 安装/卸载及回归完整日志 |

### 6. 测试后清理（重装数据库或再次测试前必做）

smoke 脚本存在失败用例时会以非 0 码直接退出，**不会执行收尾清理**，cms/ogracd 进程与测试数据会残留；且回归流程会修改代码目录属主并往用户 `~/.bashrc` 写入环境变量，直接重装会失败。继续安装或测试前，请依次执行：

```shell
# 1. 停止残留的 cms/ogracd 进程
kill -9 $(pidof ogracd) $(pidof cms) 2>/dev/null || true

# 2. 清理回归数据目录
rm -rf /home/regress/og_regress
rm -rf /home/regress/ograc_data/*

# 3. 恢复 install.py 属主（回归流程曾 chown 给 ogracdba，
#    root 重装会触发 "The owner of install.py" 安全检查而失败）
chown root:root pkg/install/install.py

# 4. 清理 .bashrc 中回归写入的 OGDB/GCC_HOME 等环境变量
#    （残留会导致 install.py 误判 "Database has been installed already"）
sed -i '/OGDB/d; /og_regress/d; /ograc_data/d' /home/ogracdba/.bashrc

# 5. 卸载单机实例
sh build/local_install.sh clean -u ogracdba
```

> **注意**：若重装时报 `/home/ogracdba/logs` Permission denied，先执行 `chown -R ogracdba:ogracdba /home/ogracdba/logs` 再重试。

## 文档

更多安装指南、教程和API请参考[用户文档](https://docs.opengauss.org/zh/docs/latest/ograc/about_ograc/product_description/ograc_overview.html)。

## 下载

下载体验oGRAC请参考[下载](https://download-opengauss.osinfra.cn/archive_test/oGRAC/)

## 社区

### 治理

查看openGauss是如何实现开放[治理](https://gitcode.com/opengauss/community/blob/master/governance.md)。

### 交流

- 线上交流：https://opengauss.org/zh/community/onlineCommunication/
- 社区论坛：https://discuss.opengauss.org/

## 贡献

欢迎大家来参与贡献。详情请参阅我们的[社区贡献](https://opengauss.org/zh/contribution/)。

## 许可证

[MulanPSL-2.0](http://license.coscl.org.cn/MulanPSL2)
