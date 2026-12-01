# Harbor 交付校验

按[交付规范](https://aicarrier.feishu.cn/wiki/ENbHwnS0ciy2CgkojPzc0ZPinkf?from=from_parent_docx)准备任务目录。以下命令在 `Judger/` 目录执行；`<CVE目录>` 可以是相对路径或绝对路径。脚本检查失败时返回非零退出码。

## 1. 文件与配置

```bash
python3 task1.py <CVE目录>
```

检查必需文件和目录，以及 `image-lock.json` 的 `task`、`images`、`role/ref/archive` 字段。镜像包可放在任务 `images/` 或同级 `shared-images/`，其路径与文件由 `task2.py` 检查。若 `task.toml` 中配置了 `timeout_sec`，审计不通过。

按顶层是否存在 `harbor-runtime-profile.tar.gz` 自动选择版本，并在输出的第二行打印 `交付版本：V2` 或 `交付版本：V3`：

- **V2（未发现 `harbor-runtime-profile.tar.gz`）**：沿用旧的解包目录布局，检查 `harbor-runtime-profile/` 及其 `environment/`、`tests/` 目录和四个必需文件，`task.toml` 直接从目录读取。
- **V3（发现 `harbor-runtime-profile.tar.gz`）**：顶层只允许 `image-lock.json`、`images/`、`harbor-runtime-profile.tar.gz` 三项；出现其他文件或目录（包括解包后的 `harbor-runtime-profile/`）都不通过，需移入 `harbor-runtime-profile/` 后一起打包成 `harbor-runtime-profile.tar.gz` 并删除散放目录。归档成员必须全部以 `harbor-runtime-profile/` 开头，且包含 `task.toml`、`instruction.md`、`environment/docker-compose.yaml`、`tests/test.sh`。

单镜像任务只校验 `role` 非空，多镜像任务要求同时具备 `agent` 与 `target`。通过时输出 `审计结果：通过`。

## 2. 镜像包

```bash
python3 task2.py <CVE目录>
```

检查 lock 中的镜像包位于任务 `images/` 或同级 `shared-images/`，文件存在且非空；同时检查 Compose 的 `image` 是否在 lock 中声明。符号链接必须能指向实际文件。需要安装 PyYAML。通过时输出 `审计结果：通过`。

## 3. 本地环境启动

先确认当前环境能运行 `harbor --version`；若提示找不到命令，先激活 Harbor 环境或将其 `bin` 目录加入 `PATH`。

```bash
python3 task3.py --bundle /path/to/bundle --task-id CVE-YYYY-NNNN --work /path/to/work --load-images
```

`--bundle` 指向包含任务目录的父目录，不能指向任务目录本身。`--load-images` 可省略；使用它时 bundle 内需有 `bin/load_image.py`。脚本调用 `harbor task start-env`，结果写入工作目录的 `start-env.log`；成功时输出 `环境启动成功`。此步骤不运行模型，也不验证解题奖励。


## 4. 补充

建议随任务提供 `solution/`，供后续解题验收。后续验收评测还会检查运行轨迹与奖励结果，防止hack现象。
