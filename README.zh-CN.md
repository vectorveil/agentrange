# AgentRange · AI 应用安全靶场

[English](README.md) · **简体中文**

AgentRange 是一个在本机运行的 AI 应用安全教学靶场。你可以观察一次订单查询如何从用户提问变成工具调用，再变成最终回答。在支持对比的场景中，还可以用同一请求比较 L0（无防护）、L1（加固）和 L2（护栏）的行为。

![AgentRange 中文场景地图，展示十个风险分类](docs/images/scenario-map-zh-cn.png)

*登录后的首页按 10 个风险分类展示 30 个场景。点击分类卡片可以查看对应实验，右上角显示三档防御级别。*

## 首次运行

准备 **Python 3.11+ 或 uv**。启动器要求至少 **8 GiB 内存、8 GiB 可用磁盘**，建议 16 GiB 内存。Apple 芯片 Mac 可使用 MLX；Intel Mac 和 Linux 可使用本地 Ollama 或已运行的 Docker。Windows 请在 WSL2 中运行；使用 Docker Desktop 时启用 WSL 集成。

### 方式一：让 AI 助手快速安装

如果你的 AI 助手能在本机终端执行命令，复制下面这句话给它即可，不必再手动执行方式二：

> 请按照 https://github.com/vectorveil/agentrange 的 README，用项目自带的脚本在我的电脑上部署靶场：先检查环境，优先复用已有的兼容模型，下载大文件或需要管理员权限前先问我，最后确认服务和模型都已就绪，并告诉我本机访问地址。

### 方式二：手动安装

```bash
git clone https://github.com/vectorveil/agentrange.git
cd agentrange
./run.sh doctor  # 检查环境，不拉取模型
./run.sh         # 安装缺失依赖、启动 Web 服务并准备模型
```

1. 按启动向导选择推理方式。**仓库不包含模型权重**：优先复用匹配的本地模型，缺少权重或依赖时需要联网下载。
2. 打开终端打印的地址（默认 `http://127.0.0.1:8600`），注册或登录本机账号。下载期间可以浏览页面，模型实验暂未就绪。
3. 等待出现 `restart_required`，再执行 **`./run.sh restart`**。启动器会验证文本生成和工具调用，显示「已就绪」后即可开始。

**第一次看什么？** 登录后访问 `/static/request-flow.html`，点击「运行本人订单查询」，依次查看发送给模型的消息、工具返回的数据和最终回答。想了解防护设计，可以从首页进入「防御手册」。

## 首次启动会安装或下载什么？

默认模型系列是 **Qwen3.5-4B**。启动器只选**一种**推理后端：优先复用匹配的本地服务或模型；有多种可用方式时会提示选择。首次启动也可用 `./run.sh --backend mlx` **或** `./run.sh --backend ollama` 代替 `./run.sh`，不必下载两套权重。

| 适用情况 | 启动器会准备的内容 |
| --- | --- |
| Web 服务 | 本机部署先检查 FastAPI 和 Uvicorn，缺少时按 [requirements.txt](requirements.txt) 安装 `fastapi==0.165.0`、`uvicorn==0.55.0`, `starlette==1.10.0` 及其 pip 依赖。Docker 部署则把它们装进应用镜像。 |
| Apple 芯片 Mac 选择 MLX | 若未复用现有模型服务，启动器按 [requirements-mlx.txt](requirements-mlx.txt) 准备 `mlx==0.32.4`、`mlx-lm==0.32.2`。4 位量化模型是 `mlx-community/Qwen3.5-4B-MLX-4bit`，版本固定在 [model-manifest.json](model-manifest.json)。默认保存到 `models/Qwen3.5-4B-MLX-4bit/`，匹配的文件会复用并校验 SHA-256。 |
| 选择 Ollama | 使用已安装的 Ollama 或正在运行的 Docker；本地缺少 `qwen3.5:4b` 时才拉取模型。容器方式使用 `ollama/ollama:0.40.16` 镜像，原生 Ollama 不需要该镜像。 |
| 可选容器实验 | 默认关闭。标准应用容器不挂载宿主机 Docker 套接字。 |

如果希望 **Web 服务也在容器内运行**，先启动 Docker，再执行 `./deploy.sh`（等价于 `./run.sh --docker`）。这只改变部署方式，不改变模型系列。标准安装流程不需要另找模型下载脚本，也不用手动执行 `pip install`。

## 后台运行与排查

| 任务 | 在仓库根目录执行 |
| --- | --- |
| 启动后不跟踪下载进度 | `./run.sh --detach` |
| 查看下载阶段、模型连接与服务状态 | `./run.sh status` |
| 模型准备完成后加载并验证 | `./run.sh restart` |
| 停止项目管理的服务，保留模型和学习进度 | `./run.sh stop` |

Web 服务和下载任务都在后台运行。看到下载进度后，关闭终端或按 Ctrl+C 只会结束进度显示。页面能打开但实验未就绪时，先查 `status`：下载中可以看 `data/download.log`，提示重启则执行 `restart`。本机部署的 Web 服务日志在 `data/app.log`。

## 代码与数据

- [backend/](backend/) 是 FastAPI 后端，负责账号、进度、场景和工具；[frontend/](frontend/) 是静态页面，无需单独构建。
- [run.sh](run.sh) 和 [launcher.py](launcher.py) 管理环境和服务。[model-manifest.json](model-manifest.json) 记录 MLX 模型版本及校验值，不是权重文件。
- 账号与进度保存在 `data/lab.db`。`backend/fixtures/` 中的日志和工单均为虚构教学样本，不包含学员记录、课程视频或模型权重。
- 服务默认绑定本机回环地址；标准容器部署不挂载宿主机 Docker 套接字，真实容器执行默认关闭。请使用可信的本地开发环境。

## 许可

本仓库中的自有代码、文档和教学材料采用 [MIT 许可证](LICENSE)，允许商用、修改和再分发，请保留版权及许可声明。第三方组件保留原许可：见[图标许可声明](LICENSES/Lucide-Feather.txt)。另行下载的模型权重不在本授权范围内。
