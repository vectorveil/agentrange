# AgentRange · AI Application Security Lab

**English** · [简体中文](README.zh-CN.md)

AgentRange is a local lab for studying how AI applications use tools. Follow an order lookup from the user's question to the model's tool call and final answer. In scenarios that support comparison, try the same request at L0 (no safeguards), L1 (hardening), and L2 (guardrails) to see what changes.

![AgentRange scenario map in English with ten risk categories](docs/images/scenario-map-en.png)

*The signed-in home page groups 30 scenarios into 10 risk categories. Select a card to see its exercises; the top-right panel shows the three defense levels.*

## First run

Install **Python 3.11+ or uv**. The launcher requires at least **8 GiB RAM and 8 GiB of free disk space**; 16 GiB RAM is recommended. Apple silicon Macs can use MLX. On Intel Macs and Linux, use a local Ollama installation or a running Docker engine. On Windows, run the commands in WSL2 and enable WSL integration if using Docker Desktop.

### Option 1: Quick setup with an AI assistant

If your AI assistant can run commands in your local terminal, paste this request instead of running the manual steps below:

> Set up https://github.com/vectorveil/agentrange on my computer using the repository’s README and setup scripts: check my environment, reuse any compatible local model, ask me before downloading large files or requesting administrator privileges, then verify that the service and model are ready and give me the local URL.

### Option 2: Set up manually

```bash
git clone https://github.com/vectorveil/agentrange.git
cd agentrange
./run.sh doctor  # Inspect the environment; does not fetch the model
./run.sh         # Install missing dependencies, start the web app, and prepare the model
```

1. Follow the prompts to select a model runtime. **Model weights are not included.** The launcher reuses a matching local model when available. Missing dependencies or weights require internet access on first setup.
2. Open the address printed in the terminal (default: `http://127.0.0.1:8600`). Register or sign in with a local account. You can browse during setup, but model-backed exercises are not yet ready.
3. Wait for `restart_required`, then run **`./run.sh restart`**. The launcher verifies text generation and tool calling before marking the model ready.

**Where to start:** After signing in, open the order-query walkthrough at `/static/request-flow.html` and run the lookup. Read the messages sent to the model, the data returned by the tool, and the final answer in order. Open the defense handbook from the home page to learn why the safeguards work.

## What gets installed or downloaded?

The default model family is **Qwen3.5-4B**. The launcher selects **one** inference backend: it reuses a compatible local service or model when available and prompts when multiple options are eligible. To choose explicitly on first setup, run `./run.sh --backend mlx` **or** `./run.sh --backend ollama` instead of plain `./run.sh`. You do not need both sets of weights.

| When | What the launcher prepares |
| --- | --- |
| Web app | For a native deployment, it checks for FastAPI and Uvicorn. If missing, it installs [requirements.txt](requirements.txt): `fastapi==0.165.0` and `uvicorn==0.55.0`, `starlette==1.10.0`, plus their pip dependencies. Docker deployment installs these in the app image instead. |
| MLX on Apple silicon | If not reusing an existing endpoint, it prepares the Python runtime using [requirements-mlx.txt](requirements-mlx.txt): `mlx==0.32.4` and `mlx-lm==0.32.2`. It obtains the 4-bit model `mlx-community/Qwen3.5-4B-MLX-4bit` at the revision in [model-manifest.json](model-manifest.json). The default location is `models/Qwen3.5-4B-MLX-4bit/`; matching files are reused and verified by SHA-256. |
| Ollama | The launcher uses an installed Ollama runtime or a running Docker engine. It requests `qwen3.5:4b` only if missing. The container fallback uses `ollama/ollama:0.40.16`; native Ollama does not need that image. |
| Optional container labs | Disabled by default; the standard application container has no host Docker socket. |

For a containerized **web app**, start Docker first and run `./deploy.sh` (equivalent to `./run.sh --docker`). This changes where the app runs, not which model family it uses. No separate model download script or manual `pip install` is required for the standard flow.

## Background services and troubleshooting

| Task | Command from the repository root |
| --- | --- |
| Launch without following download progress | `./run.sh --detach` |
| Check setup progress, model connectivity, and service status | `./run.sh status` |
| Load and verify the model after setup | `./run.sh restart` |
| Stop project-managed services without deleting weights or progress | `./run.sh stop` |

The web server and download worker run in the background. Once download progress is displayed, closing the terminal or pressing Ctrl+C stops only the progress display. If the page opens but exercises are not ready, check `status` first. See `data/download.log` for download progress, or run `restart` if requested. Native deployments write web server logs to `data/app.log`.

## Code and local data

- [backend/](backend/) is the FastAPI service for accounts, progress, scenarios, and tool logic. [frontend/](frontend/) contains static pages served directly by the backend; there is no separate frontend build.
- [run.sh](run.sh) and [launcher.py](launcher.py) manage setup and services. [model-manifest.json](model-manifest.json) lists the MLX model revision and checksums, not the weights.
- Accounts and progress stay in `data/lab.db`. The log and ticket examples bundled in `backend/fixtures/` are synthetic. No user records, videos or model weights are included.
- Services bind to loopback. The standard container deployment does not mount the host Docker socket; real container execution is off by default. Use a trusted local development machine.

## License

Original code, documentation, and teaching materials in this repository use the [MIT License](LICENSE). Commercial use, modification, and redistribution are permitted subject to retaining the copyright and permission notices. Third-party components retain their own licenses; see the [icon notices](LICENSES/Lucide-Feather.txt). Separately downloaded model weights are not covered by this license.
