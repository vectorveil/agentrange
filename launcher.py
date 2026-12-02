#!/usr/bin/env python3
"""AgentRange installation wizard and owned-service supervisor (Python 3.11+, stdlib)."""
from __future__ import annotations
import argparse, contextlib, fcntl, hashlib, json, os, platform, shutil, signal, socket, subprocess, sys, time, urllib.error, urllib.request, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = ROOT / 'data'
CONFIG = DATA / 'runtime.json'
STATE = DATA / 'setup-state.json'
MODEL_NAME = 'qwen3.5:4b'
OLLAMA_IMAGE = 'ollama/ollama:0.40.16'
GIB = 1024 ** 3


def read_json(path, default=None):
    try:
        value = json.loads(Path(path).read_text())
        return value if isinstance(value, dict) else ({} if default is None else default)
    except (OSError, ValueError):
        return {} if default is None else default


def write_json(path, value):
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    temporary.chmod(0o600); os.replace(temporary, path)


def state(phase, message, **extra):
    value = read_json(STATE)
    value.update(phase=phase, message=message, updated=time.time(), **extra)
    write_json(STATE, value)
    return value


@contextlib.contextmanager
def lock(name, blocking=False):
    DATA.mkdir(parents=True, exist_ok=True)
    with (DATA / name).open('a') as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        except BlockingIOError:
            raise RuntimeError('已有启动/下载任务运行，请使用 ./run.sh status 查看。')
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def command(argv, timeout=20):
    return subprocess.run([str(x) for x in argv], capture_output=True, text=True, timeout=timeout)


def api(url, path, body=None, timeout=5):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url.rstrip('/') + path, data=data, headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return json.load(response)


def endpoint_kind(url):
    try:
        identity = api(url, '/api/runtime')
        if identity.get('engine') == 'mlx' or identity == {'status': 'ok'}:
            return 'mlx'
    except Exception:
        pass
    try:
        if 'version' in api(url, '/api/version'):
            return 'ollama'
    except Exception:
        pass
    return None


def port_open(port):
    with socket.socket() as s:
        s.settimeout(.2)
        return s.connect_ex(('127.0.0.1', int(port))) == 0


def memory_bytes():
    if platform.system() == 'Darwin':
        result = command(['sysctl', '-n', 'hw.memsize'])
        return int(result.stdout.strip()) if result.returncode == 0 else 0
    try:
        return int(next(line.split()[1] for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith('MemTotal:'))) * 1024
    except (OSError, StopIteration, ValueError):
        return 0



def ollama_executable():
    candidates = [shutil.which('ollama'), '/Applications/Ollama.app/Contents/Resources/ollama',
                  str(Path.home() / 'Applications/Ollama.app/Contents/Resources/ollama'),
                  '/opt/homebrew/bin/ollama', '/usr/local/bin/ollama']
    return next((str(p) for p in candidates if p and Path(p).is_file() and os.access(p, os.X_OK)), None)


def probe_mlx(python):
    """Probe in a child: an import failure/Metal crash must not kill the wizard."""
    result = {'python': str(python), 'status': 'not_installed', 'versions': {}}
    code = ('import importlib.metadata as m,json; found={}; '
            '\nfor n in ("mlx","mlx-lm"):'
            '\n try: found[n]=m.version(n)'
            '\n except m.PackageNotFoundError: pass'
            '\nprint(json.dumps(found))')
    try:
        packages = command([python, '-B', '-c', code], timeout=8)
        if packages.returncode:
            raise RuntimeError(packages.stderr.strip()[-400:] or 'Python 探测失败')
        result['versions'] = json.loads(packages.stdout)
        if not isinstance(result['versions'], dict): raise ValueError('版本信息格式异常')
        if not result['versions']: return result
        result['status'] = 'broken'
        if len(result['versions']) != 2:
            result['error'] = '缺少 mlx 或 mlx-lm'; return result
        imported = command([python, '-B', '-c', 'import mlx.core, mlx_lm; print("MLX_IMPORT_OK")'], timeout=15)
        result['status'] = 'ready' if imported.returncode == 0 else 'broken'
        if imported.returncode:
            result['error'] = imported.stderr.strip()[-400:] or f'import exit={imported.returncode}'
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError, RuntimeError) as exc:
        result.update(status='probe_failed', error=str(exc)[-400:])
    return result


def model_files_status(directory, verify=False):
    """Only the pinned project model may be called SHA256 verified."""
    directory = Path(directory)
    entries = manifest().get('files', [])
    missing, invalid, partial = [], [], []
    present = 0
    try:
        for entry in entries:
            path = directory / entry['path']
            part = path.with_name(path.name + '.part')
            if part.is_file(): partial.append({'file': entry['path'], 'bytes': part.stat().st_size})
            if not path.is_file(): missing.append(entry['path']); continue
            present += 1
            if path.stat().st_size != entry['size'] or (verify and not valid_file(path, entry)):
                invalid.append(entry['path'])
        status = ('invalid' if invalid else 'partial' if present or partial else 'missing')
        if entries and not missing and not invalid:
            status = 'verified' if verify else 'complete_unverified'
        if not entries: status = 'unknown'
        return {'path': str(directory), 'status': status, 'files_present': present, 'files_total': len(entries),
                'missing': missing, 'invalid': invalid, 'partials': partial,
                'verification': 'sha256' if verify else 'size_only'}
    except OSError as exc:
        return {'path': str(directory), 'status': 'probe_failed', 'error': str(exc)}


def cached_models():
    """Bounded locations, not a whole-disk scan; cache presence is not readiness."""
    hf = Path(os.getenv('HF_HUB_CACHE') or os.getenv('HUGGINGFACE_HUB_CACHE') or
              str(Path(os.getenv('HF_HOME', str(Path.home() / '.cache/huggingface'))) / 'hub')).expanduser()
    folders = list((ROOT / 'models').glob('*/config.json')) + list(hf.glob('models--*/snapshots/*/config.json'))
    models = []
    for config in folders:
        directory = config.parent
        try:
            weights = list(directory.glob('*.safetensors')) + list(directory.glob('*.gguf'))
            index = read_json(directory / 'model.safetensors.index.json')
            shards = set(index.get('weight_map', {}).values())
            # HF symlinks with missing blobs fail is_file; only check declared shards.
            complete = bool(weights) and all(w.is_file() and w.stat().st_size > 0 for w in weights)
            if shards: complete = complete and all((directory / n).is_file() for n in shards)
            models.append({'path': str(directory), 'name': directory.parent.parent.name.removeprefix('models--').replace('--', '/')
                           if directory.parent.name == 'snapshots' else directory.name,
                           'status': 'cached_unverified' if complete else 'partial',
                           'bytes': sum(w.stat().st_size for w in weights if w.is_file())})
        except (OSError, TypeError, AttributeError) as exc:
            models.append({'path': str(directory), 'status': 'probe_failed', 'error': str(exc)})
    return models, hf



def listener_mlx(url):
    """Identify a legacy adapter using the PID actually listening on this port."""
    from urllib.parse import urlparse
    import shlex
    try:
        parsed = urlparse(url); port = parsed.port or 80
        listeners = command(['lsof', '-nP', '-iTCP:' + str(port), '-sTCP:LISTEN', '-Fp'], timeout=3)
        for line in listeners.stdout.splitlines():
            if not line.startswith('p') or not line[1:].isdigit(): continue
            pid = line[1:]
            process = command(['ps', '-p', pid, '-o', 'command='], timeout=3)
            argv = shlex.split(process.stdout.strip())
            index = next((i for i,a in enumerate(argv) if Path(a).name == 'mlx_ollama_server.py'), None)
            if index is None: continue
            result = {'pid': int(pid), 'identity_source': 'listening_process', 'model_path': None}
            if index + 1 < len(argv) and not argv[index+1].startswith('-'):
                path = Path(argv[index+1]).expanduser()
                if not path.is_absolute():
                    cwd = command(['lsof', '-a', '-p', pid, '-d', 'cwd', '-Fn'], timeout=3)
                    base = next((x[1:] for x in cwd.stdout.splitlines() if x.startswith('n')), None)
                    if base: path = Path(base) / path
                if path.is_absolute(): result['model_path'] = str(path.resolve())
            return result
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        pass
    return None


def probe_endpoint(url):
    from urllib.parse import urlparse
    parsed = urlparse(url)
    result = {'url': url, 'status': 'unreachable', 'engine': None, 'models': [], 'loaded': None}
    if parsed.scheme != 'http' or parsed.hostname not in {'localhost', '127.0.0.1', '::1'}:
        result['status'] = 'not_probed_nonlocal'; return result
    legacy = False
    try:
        identity = api(url, '/api/runtime', timeout=1)
        legacy = identity == {'status': 'ok'}
        if isinstance(identity, dict) and identity.get('engine') == 'mlx':
            result.update(status='running', engine='mlx', loaded=[identity['model']] if identity.get('model') else None)
    except Exception:
        pass
    if legacy and not result['engine']:
        listener = listener_mlx(url)
        if listener: result.update(status='running', engine='mlx', **listener)
    if not result['engine']:
        try:
            version = api(url, '/api/version', timeout=1)
            if isinstance(version, dict) and isinstance(version.get('version'), str):
                result.update(status='running', engine='ollama_compatible' if legacy else 'ollama', version=version['version'])
        except Exception as exc:
            result['error'] = str(exc)[-300:]
    if not result['engine']: return result
    try:
        tags = api(url, '/api/tags', timeout=2)['models']
        if not isinstance(tags, list): raise ValueError('models 非列表')
        result['models'] = [{'name': m.get('name') or m.get('model'), 'size': m.get('size')}
                            for m in tags if isinstance(m, dict)]
        result['target_present'] = any(m['name'] == MODEL_NAME for m in result['models'])
        if result.get('identity_source') == 'listening_process':
            result['loaded'] = [m['name'] for m in result['models'] if m['name']]
    except Exception as exc:
        result['models_error'] = str(exc)[-300:]
    if result['engine'] in {'ollama', 'ollama_compatible'}:
        try:
            loaded = api(url, '/api/ps', timeout=2)['models']
            if not isinstance(loaded, list): raise ValueError('models 非列表')
            result['loaded'] = [m.get('name') or m.get('model') for m in loaded if isinstance(m, dict)]
        except Exception as exc:
            result['loaded_error'] = str(exc)[-300:]
    return result


def ollama_disk_models():
    directory = Path(os.getenv('OLLAMA_MODELS', str(Path.home() / '.ollama/models'))).expanduser()
    models = []
    try:
        for path in (directory / 'manifests').glob('*/*/*/*'):
            if not path.is_file(): continue
            item = read_json(path); descriptors = [item.get('config', {})] + item.get('layers', [])
            valid = bool(descriptors) and bool(item.get('layers'))
            for entry in descriptors:
                digest = entry.get('digest', '')
                if not digest.startswith('sha256:') or len(digest) != 71:
                    valid = False; continue
                blob = directory / 'blobs' / digest.replace(':', '-')
                if not blob.is_file() or blob.stat().st_size != entry.get('size'): valid = False
            relative = path.relative_to(directory / 'manifests')
            models.append({'name': '/'.join(relative.parts[1:-1]) + ':' + relative.name,
                           'path': str(path), 'status': 'cached_unverified' if valid else 'partial'})
        partials = [str(p) for p in (directory / 'blobs').glob('*partial*')]
        return {'path': str(directory), 'models': models, 'partial_files': partials,
                'note': '宿主机缓存；未挂载的 Docker 卷及其他用户目录未扫描；文件大小检查不代表哈希验证。'}
    except (OSError, TypeError, AttributeError) as exc:
        return {'path': str(directory), 'models': models, 'error': str(exc)}


def detect_docker_ready():
    try:
        return bool(shutil.which('docker') and command(['docker', 'info', '--format', '{{.ServerVersion}}'], timeout=5).returncode == 0)
    except (OSError, subprocess.TimeoutExpired):
        return False


def local_inventory(args=None, docker_ready=False):
    saved = read_json(CONFIG)
    def option(name, env, default):
        return getattr(args, name, None) or (saved.get(name) if saved else None) or os.getenv(env) or default
    python = option('mlx_python', 'MLX_PYTHON', str(ROOT / '.venv-mlx/bin/python'))
    directory = option('model_dir', 'MLX_MODEL_DIR', str(ROOT / 'models/Qwen3.5-4B-MLX-4bit'))
    candidates = [python, str(ROOT / '.venv-mlx/bin/python'), str(ROOT / '.venv/bin/python'), sys.executable]
    if os.getenv('VIRTUAL_ENV'): candidates.append(str(Path(os.environ['VIRTUAL_ENV']) / 'bin/python'))
    environments = []; seen = set()
    for candidate in candidates:
        # Do not resolve venv Python symlinks: that would lose their site-packages.
        path = Path(candidate).expanduser().absolute()
        if str(path) not in seen and path.is_file(): environments.append(probe_mlx(path))
        seen.add(str(path))
    urls = [saved.get('url'), 'http://127.0.0.1:11434']
    if args is not None: urls.insert(0, f'http://127.0.0.1:{args.model_port}')
    if os.getenv('OLLAMA_HOST'):
        host = os.environ['OLLAMA_HOST']; urls.append(host if '://' in host else 'http://' + host)
    endpoints = [probe_endpoint(url) for url in dict.fromkeys(u.rstrip('/') for u in urls if u)]
    for endpoint in endpoints:
        if endpoint.get('model_path'):
            endpoint['model_files'] = model_files_status(endpoint['model_path'])
    caches, hf = cached_models(); containers = []; docker_error = None
    if docker_ready:
        try:
            listing = command(['docker', 'ps', '-a', '--format', '{{json .}}'], timeout=5)
            if listing.returncode: raise RuntimeError(listing.stderr.strip())
            for line in listing.stdout.splitlines():
                item = json.loads(line)
                if 'ollama' in item.get('Image', '').lower():
                    containers.append({key: item.get(key) for key in ['Names', 'Image', 'State', 'Status', 'Ports']})
        except (OSError, ValueError, TypeError, subprocess.TimeoutExpired, RuntimeError) as exc:
            docker_error = str(exc)
    executable = ollama_executable()
    version = None
    if executable:
        try:
            result = command([executable, '--version'], timeout=5)
            version = (result.stdout + result.stderr).strip()[-400:]
        except (OSError, subprocess.TimeoutExpired) as exc: version = str(exc)
    return {'mlx': {'environments': environments,
                    'installed': any(e['versions'] for e in environments),
                    'ready': any(e['status'] == 'ready' for e in environments),
                    'selected_python': str(Path(python).expanduser().absolute()),
                    'model': model_files_status(Path(directory).expanduser(), getattr(args, 'verify_models', False)),
                    'cached_models': caches, 'hf_cache': str(hf)},
            'ollama': {'installed': bool(executable), 'executable': executable, 'version': version,
                       'app_present': any(p.exists() for p in [Path('/Applications/Ollama.app'), Path.home() / 'Applications/Ollama.app']),
                       'disk': ollama_disk_models(), 'containers': containers, 'docker_error': docker_error},
            'endpoints': endpoints,
            'download': {'phase': read_json(STATE).get('phase', 'not_started'),
                         'active': owned_process(read_json(record_path('download')))},
            'note': '仅检查指定解释器、项目/常用缓存及指定/默认本地端点；未发起下载、启动或推理。服务在线不等于推理/工具调用已通过。'}


def show_inventory(inventory):
    labels = {'ready': '依赖可导入', 'broken': '依赖异常', 'probe_failed': '检测失败', 'not_installed': '未安装',
              'missing': '未下载', 'partial': '文件不完整/下载未完成', 'invalid': '文件大小或哈希异常',
              'verified': 'SHA256 校验通过', 'complete_unverified': '文件大小完整（未校验 SHA256）',
              'cached_unverified': '存在缓存（未验证可推理）', 'unknown': '状态未知',
              'running': '服务运行中', 'unreachable': '服务未响应', 'not_probed_nonlocal': '非本地端点，未探测'}
    mlx, ollama = inventory['mlx'], inventory['ollama']
    print('本地 MLX：')
    for item in mlx['environments']:
        print(f"  {item['python']}: {labels[item['status']]} {json.dumps(item['versions'], ensure_ascii=False)}" +
              (' · ' + item['error'] if item.get('error') else ''))
    if not mlx['environments']: print('  未找到已检查位置的 Python 环境')
    model = mlx['model']; print(f"  目标模型 {model['path']}: {labels[model['status']]}")
    if model.get('files_total'):
        print(f"  文件 {model['files_present']}/{model['files_total']} · .part {len(model['partials'])} 个")
    for item in mlx['cached_models']:
        print(f"  本地模型 {item.get('name', '')}: {labels[item['status']]} · {item['path']}")
    print('本地 Ollama：' + (f"已安装 · {ollama['executable']} · {ollama['version']}" if ollama['installed'] else
                              '未找到原生可执行程序' + ('（发现 App）' if ollama['app_present'] else '')))
    for item in ollama['disk']['models']:
        print(f"  磁盘模型 {item['name']}: {labels[item['status']]}")
    print(f"  未完成缓存分片 {len(ollama['disk'].get('partial_files', []))} 个")
    if ollama['disk'].get('error'): print('  缓存检测失败：' + ollama['disk']['error'])
    for item in ollama['containers']:
        print(f"  Docker {item['Names']}: {item['Status']} · {item['Image']} · {item['Ports']}")
    if ollama['docker_error']: print('  容器检测失败：' + ollama['docker_error'])
    for endpoint in inventory['endpoints']:
        print(f"端点 {endpoint['url']}: {labels[endpoint['status']]} · {endpoint['engine'] or '未知引擎'}")
        if endpoint['engine']:
            if endpoint.get('model_path'):
                print('  服务模型目录：' + endpoint['model_path'] + ' · ' + labels[endpoint['model_files']['status']])
            print('  已下载模型：' + (', '.join(str(m['name']) for m in endpoint['models']) or '无/未读取到'))
            loaded = endpoint['loaded']; print('  已加载模型：' + ('未知' if loaded is None else ', '.join(loaded) or '无'))
            print('  目标 ' + MODEL_NAME + ': ' + ('存在' if endpoint.get('target_present') else '未发现/未确认'))
            for key in ['models_error', 'loaded_error']:
                if endpoint.get(key): print('  查询失败：' + endpoint[key])
    print('下载任务：' + ('运行中' if inventory['download']['active'] else '未运行') + ' · 记录阶段 ' + str(inventory['download']['phase']))
    print(inventory['note'])


def detect(args=None):
    system, machine = platform.system(), platform.machine().lower()
    memory = memory_bytes()
    docker_cli = bool(shutil.which('docker'))
    try:
        docker = bool(docker_cli and command(['docker', 'info', '--format', '{{.ServerVersion}}']).returncode == 0)
    except (OSError, subprocess.TimeoutExpired):
        docker = False
    disk = shutil.disk_usage(ROOT).free
    resources = memory >= 8 * GIB and disk >= 8 * GIB
    inventory = local_inventory(args, docker)
    return {'local_runtime': inventory, 'system': system, 'machine': machine, 'memory_gib': round(memory / GIB, 1),
            'free_disk_gib': round(disk / GIB, 1), 'python': platform.python_version(),
            'docker_installed': docker_cli, 'docker_ready': docker,
            'ollama_installed': inventory['ollama']['installed'], 'uv_installed': bool(shutil.which('uv')),
            'mlx_eligible': resources and system == 'Darwin' and machine == 'arm64',
            'ollama_eligible': resources and (inventory['ollama']['installed'] or docker or
                any(e.get('engine') == 'ollama' and e.get('status') == 'running' for e in inventory.get('endpoints', []))),
            'resources_eligible': resources, 'memory_recommended_gib': 16,
            'sandbox': '容器执行可准备' if docker else '仅模拟实验；真实执行需 Docker 服务及镜像',
            'resource_note': '8 GiB 内存/8 GiB 可用磁盘是初筛阈值，16 GiB 内存更合适；最终以实际推理为准。'}


def show_checks(checks):
    print(f"系统 {checks['system']} / {checks['machine']} · Python {checks['python']}")
    print(f"内存 {checks['memory_gib']} GiB · 磁盘可用 {checks['free_disk_gib']} GiB")
    print('Docker: ' + ('已就绪' if checks['docker_ready'] else '未就绪'))
    print('MLX: ' + ('适用（依赖按需安装）' if checks['mlx_eligible'] else '未通过 Apple Silicon / 资源检查'))
    print('Ollama: ' + ('适用（原生程序或 Docker）' if checks['ollama_eligible'] else '需安装 Ollama 或启动 Docker，并满足资源要求'))
    print(checks['resource_note']); print(checks['sandbox'])
    if checks.get('local_runtime'): show_inventory(checks['local_runtime'])


def choose(checks, selected=None):
    available = [name for name in ['mlx', 'ollama'] if checks[name + '_eligible']]
    if selected:
        if selected not in available:
            raise RuntimeError(f'{selected} 未通过环境检查，请查看 ./run.sh doctor。')
        return selected
    if not available:
        raise RuntimeError('环境预检未通过；请准备内存、磁盘及 MLX/Ollama 所需环境后重试。')
    inventory = checks.get('local_runtime', {})
    existing = {e.get('engine') for e in inventory.get('endpoints', [])
                if e.get('status') == 'running' and e.get('engine') in available
                and (e.get('target_present') or e.get('engine') == 'ollama')}
    if not existing:
        existing = ({'mlx'} if inventory.get('mlx', {}).get('ready') and 'mlx' in available else set())
        if inventory and checks.get('ollama_installed') and 'ollama' in available: existing.add('ollama')
    if len(existing) == 1:
        selected = next(iter(existing)); print('[复用] 自动选择已有可用推理方式：' + selected, flush=True); return selected
    if len(available) == 1:
        print('自动使用唯一适用方式：' + available[0]); return available[0]
    if not sys.stdin.isatty():
        raise RuntimeError('两种推理方式均适用，请通过 --backend mlx 或 --backend ollama 指定。')
    print('两种推理方式均适用：1) MLX（Apple Silicon 推荐）  2) Ollama')
    while True:
        answer = input('请选择 [1/2]：').strip().lower()
        if answer in {'1', 'mlx'}: return 'mlx'
        if answer in {'2', 'ollama'}: return 'ollama'


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as handle:
        for block in iter(lambda: handle.read(4 * 1024 * 1024), b''): h.update(block)
    return h.hexdigest()


def manifest():
    return read_json(ROOT / 'model-manifest.json')


def valid_file(path, entry):
    return path.is_file() and path.stat().st_size == entry['size'] and sha256(path) == entry['sha256']


def download_file(url, destination, size, expected_hash, progress):
    """Verified resumable HTTP download. Never promote a partial/unverified model file."""
    destination = Path(destination); destination.parent.mkdir(parents=True, exist_ok=True)
    part = destination.with_name(destination.name + '.part')
    for attempt in range(3):
        offset = part.stat().st_size if part.exists() else 0
        if offset > size: part.unlink(); offset = 0
        if offset == size:
            if sha256(part) == expected_hash:
                os.replace(part, destination); progress(size); return
            part.unlink(); offset = 0
        req = urllib.request.Request(url, headers={'Range': f'bytes={offset}-'} if offset else {})
        try:
            with urllib.request.urlopen(req, timeout=60) as response:
                if offset and response.status == 206:
                    if not response.headers.get('Content-Range', '').startswith(f'bytes {offset}-'):
                        raise ValueError('下载服务器返回的续传位置不匹配')
                elif offset:
                    offset = 0
                with part.open('ab' if offset else 'wb') as handle:
                    count = offset
                    while block := response.read(1024 * 1024):
                        handle.write(block); count += len(block); progress(count)
                        if count > size: raise ValueError('模型文件大小超出清单')
            if part.stat().st_size != size or sha256(part) != expected_hash:
                part.unlink(missing_ok=True); raise ValueError('模型文件大小或 SHA256 校验失败')
            os.replace(part, destination); return
        except Exception:
            if attempt == 2: raise
            time.sleep(attempt + 1)



def target_available(url):
    try:
        return any(m.get('name', m.get('model')) == MODEL_NAME for m in api(url, '/api/tags', timeout=3).get('models', []))
    except Exception:
        return False


def reuse_local(config, checks, args=None):
    """Adopt a matching endpoint/environment; never substitute an unrelated model."""
    from urllib.parse import urlparse
    config = dict(config)
    inventory = checks.get('local_runtime', {})
    endpoints = inventory.get('endpoints', [])
    explicit_port = getattr(args, 'explicit_model_port', False)
    explicit_dir = bool(getattr(args, 'model_dir', None) or os.getenv('MLX_MODEL_DIR'))
    explicit_python = bool(getattr(args, 'mlx_python', None) or os.getenv('MLX_PYTHON'))
    candidates = [e for e in endpoints if e.get('status') == 'running' and e.get('engine') == config['backend']]
    candidates.sort(key=lambda e: e.get('url') != config['url'])
    if config.get('reuse_endpoint') and config.get('reuse_source') != 'auto':
        candidates = [e for e in candidates if e.get('url') == config['url']]
    elif explicit_dir or explicit_python:
        candidates = []  # An explicit local environment is not silently replaced by an external service.
    if explicit_port:
        candidates = [e for e in candidates if urlparse(e.get('url', '')).port == args.model_port]
    adopted = False
    for endpoint in candidates:
        # Ollama can reuse the service even if its target model still needs pulling.
        if config['backend'] == 'mlx' and not endpoint.get('target_present'): continue
        parsed = urlparse(endpoint['url'])
        if parsed.scheme != 'http' or parsed.hostname not in {'127.0.0.1','localhost'}: continue
        port = parsed.port or 80
        if config.get('port') == port: continue
        config.update(url=endpoint['url'], model_port=port, reuse_endpoint=True,
                      reuse_source='explicit' if config.get('reuse_endpoint') and config.get('reuse_source') != 'auto' else 'auto')
        print(f"[复用] 本地 {config['backend'].upper()} 服务 {endpoint['url']}，跳过安装/启动推理服务。", flush=True)
        if endpoint.get('target_present'):
            print(f'[跳过] 目标模型 {MODEL_NAME} 已存在，跳过重复拉取；推理能力仍需就绪检查。', flush=True)
        else:
            print(f'[补齐] 本地服务缺少 {MODEL_NAME}，仅拉取该模型。', flush=True)
        adopted = True; break
    if not adopted and config.get('reuse_source') == 'auto':
        config.update(reuse_endpoint=False, reuse_source=None)
        # A stale/replaced external listener must not block missing-only local preparation.
        if not explicit_port and port_open(config['model_port']) and not owned_process(read_json(record_path('model'))):
            first = config['model_port']; port = first
            while port_open(port):
                port += 1
                if port > min(first + 50, 65535): raise RuntimeError('附近模型端口均被占用。')
            config.update(model_port=port, url=f'http://127.0.0.1:{port}')
        print('[补齐] 上次自动复用的服务已离线，将检查本地依赖和模型后仅补缺失项。', flush=True)
    if config['backend'] == 'mlx':
        mlx = inventory.get('mlx', {})
        environments = mlx.get('environments', [])
        current = next((e for e in environments if e.get('python') == config.get('mlx_python') and e.get('status') == 'ready'), None)
        if not current and not explicit_python:
            current = next((e for e in environments if e.get('status') == 'ready'), None)
        if current:
            config['mlx_python'] = current['python']
            print('[跳过] MLX 依赖已安装且可导入：' + current['python'], flush=True)
        # Only the pinned model repository is a candidate; unrelated HF models remain untouched.
        spec = manifest(); repo = spec.get('repo')
        sources = [e['model_path'] for e in endpoints if e.get('engine') == 'mlx' and e.get('target_present') and e.get('model_path')]
        sources += [m['path'] for m in mlx.get('cached_models', []) if repo and m.get('name') == repo]
        config['model_sources'] = list(dict.fromkeys(sources))
    elif checks.get('ollama_installed'):
        config['ollama_runner'] = 'native'
        print('[跳过] 原生 Ollama 已安装，不重复安装。', flush=True)
    return config


def reuse_mlx_file(config, entry, destination):
    """Reuse verified cache bytes via atomic symlink; never write into another cache."""
    destination = Path(destination)
    for directory in config.get('model_sources', []):
        source = Path(directory) / entry['path']
        if source.resolve() == destination.resolve(): continue
        if valid_file(source, entry):
            destination.parent.mkdir(parents=True, exist_ok=True)
            temporary = destination.with_name(destination.name + '.reuse-' + uuid.uuid4().hex)
            try:
                temporary.symlink_to(source.resolve()); os.replace(temporary, destination)
            finally:
                temporary.unlink(missing_ok=True)
            print('[复用] 已校验本地模型文件：' + str(source), flush=True)
            return True
    return False


def prepare_mlx(config):
    python = Path(config['mlx_python'])
    if not python.exists():
        state('preparing', '创建 MLX 推理环境……', percent=None)
        subprocess.run([sys.executable, '-m', 'venv', str(python.parent.parent)], check=True)
    if command([python, '-B', '-c', 'import mlx.core, mlx_lm']).returncode:
        detected = probe_mlx(python)
        if detected['status'] == 'probe_failed': raise RuntimeError('MLX 环境检测失败：' + detected.get('error', '未知错误'))
        requirements = [line.strip() for line in (ROOT / 'requirements-mlx.txt').read_text().splitlines()
                        if line.strip() and not line.lstrip().startswith('#')]
        missing = [r for r in requirements if r.split('==')[0] not in detected['versions']]
        if not missing: raise RuntimeError('MLX 依赖已存在但导入异常，请修复该环境或指定其他 --mlx-python。')
        print('[补齐] 仅安装缺失的 MLX 依赖：' + ', '.join(missing), flush=True)
        state('preparing', '安装缺失的 MLX 推理依赖……', percent=None)
        subprocess.run([python, '-m', 'pip', 'install', *missing], check=True)
        if command([python, '-B', '-c', 'import mlx.core, mlx_lm']).returncode:
            raise RuntimeError('MLX 依赖补齐后导入检查失败。')
    else:
        print('[跳过] MLX 依赖可用，不重复安装。', flush=True)
    spec = manifest(); directory = Path(config['model_dir']); total = sum(e['size'] for e in spec['files'])
    complete = 0; started = time.monotonic(); transferred = 0
    for entry in spec['files']:
        dest = directory / entry['path']
        if valid_file(dest, entry) or reuse_mlx_file(config, entry, dest):
            print('[跳过] 模型文件已校验：' + entry['path'], flush=True)
            complete += entry['size']; continue
        print('[补齐] 下载缺失或校验失败的模型文件：' + entry['path'], flush=True)
        previous = dest.with_name(dest.name + '.part').stat().st_size if dest.with_name(dest.name + '.part').exists() else 0
        def progress(count):
            nonlocal transferred, previous
            transferred += max(0, count - previous); previous = count
            done = complete + count
            state('downloading', '正在下载 Qwen3.5-4B（MLX）', completed=done, total=total,
                  percent=round(done / total * 100, 1), speed_bps=int(transferred / max(time.monotonic() - started, .1)),
                  file=entry['path'], progress_scope='模型文件总量')
        url = spec['base_url'].rstrip('/') + '/' + entry['path']
        download_file(url, dest, entry['size'], entry['sha256'], progress)
        complete += entry['size']
    state('downloaded', '模型文件 SHA256 校验通过', completed=total, total=total, percent=100, file='', speed_bps=0)


def record_path(role): return DATA / (role + '-service.json')


def owned_process(record):
    pid = record.get('pid')
    if not isinstance(pid, int) or pid <= 1: return False
    try:
        result = command(['ps', '-p', str(pid), '-o', 'command='])
        marker = record.get('marker')
        if not isinstance(marker, str) or not marker:
            return False
        match = result.returncode == 0 and marker in result.stdout and str(ROOT) in result.stdout
        if match and record.get('started'):
            match = command(['ps', '-p', str(pid), '-o', 'lstart=']).stdout.strip() == record['started']
        return match
    except Exception: return False


def spawn(role, argv, env=None):
    log = DATA / (role + '.log'); log.parent.mkdir(parents=True, exist_ok=True)
    with log.open('ab', buffering=0) as handle:
        child = subprocess.Popen([str(x) for x in argv], cwd=ROOT, env=env,
                                 stdin=subprocess.DEVNULL, stdout=handle, stderr=subprocess.STDOUT,
                                 start_new_session=True)
    marker = str(ROOT / 'devtools/mlx_ollama_server.py') if role == 'model' and 'mlx_ollama_server.py' in ' '.join(str(x) for x in argv) else str(ROOT)
    started = command(['ps', '-p', str(child.pid), '-o', 'lstart=']).stdout.strip()
    write_json(record_path(role), {'pid': child.pid, 'marker': marker, 'argv': [str(x) for x in argv], 'started': started})
    return child.pid


def owned_container(name):
    result = command(['docker', 'inspect', '--format', '{{index .Config.Labels "io.agentrange.root"}}', name])
    return result.returncode == 0 and result.stdout.strip() == str(ROOT)


def stop_role(role):
    rec = read_json(record_path(role))
    if rec.get('container'):
        if owned_container(rec['container']): subprocess.run(['docker', 'rm', '-f', rec['container']], check=True)
    elif owned_process(rec):
        os.kill(rec['pid'], signal.SIGTERM)
        for _ in range(100):
            if not owned_process(rec): break
            time.sleep(.1)
        else: raise RuntimeError(role + ' 服务仍在退出，请稍后重试。')
    record_path(role).unlink(missing_ok=True)


def wait_api(url, seconds=120):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            api(url, '/api/tags'); return
        except Exception: time.sleep(.5)
    raise RuntimeError('模型服务等待超时，请查看 data/model.log。')


def ensure_ollama(config):
    url = config['url']; kind = endpoint_kind(url)
    if kind:
        if kind != 'ollama': raise RuntimeError('该端口已有 MLX 服务；请为 Ollama 选择其他 --model-port。')
        return
    port = config['model_port']
    if port_open(port): raise RuntimeError('模型端口已由其他程序使用，请调整 --model-port。')
    if config['ollama_runner'] == 'native':
        env = dict(os.environ, OLLAMA_HOST=f'127.0.0.1:{port}')
        # Include the project path in argv through a tiny owned Python wrapper.
        spawn('model', [sys.executable, ROOT / 'launcher.py', '_serve-ollama'], env)
    else:
        name = config['model_container']
        if owned_container(name): subprocess.run(['docker', 'rm', '-f', name], check=True)
        if command(['docker', 'image', 'inspect', config['ollama_image']]).returncode:
            print('[补齐] 拉取缺失的 Ollama 镜像：' + config['ollama_image'], flush=True)
            subprocess.run(['docker', 'pull', config['ollama_image']], check=True)
        else:
            print('[跳过] Ollama 镜像已存在：' + config['ollama_image'], flush=True)
        subprocess.run(['docker', 'run', '-d', '--name', name, '--label', 'io.agentrange.root=' + str(ROOT),
                        '--restart', 'unless-stopped', '-p', f'127.0.0.1:{port}:11434',
                        '-v', name + '-models:/root/.ollama', config['ollama_image']], check=True)
        write_json(record_path('model'), {'container': name})
    wait_api(url)


def pull_ollama(config):
    ensure_ollama(config)
    if target_available(config['url']):
        print('[跳过] Ollama 目标模型已存在：' + MODEL_NAME, flush=True)
        state('downloaded', '本地 Ollama 目标模型已存在，跳过拉取。', percent=100)
        return
    print('[补齐] 拉取缺失的 Ollama 模型：' + MODEL_NAME, flush=True)
    req = urllib.request.Request(config['url'] + '/api/pull', data=json.dumps({'model': MODEL_NAME, 'stream': True}).encode(), headers={'Content-Type': 'application/json'})
    success = False
    with urllib.request.urlopen(req, timeout=120) as response:
        for line in response:
            if not line.strip(): continue
            event = json.loads(line)
            if event.get('error'): raise RuntimeError(event['error'])
            total, done = event.get('total', 0), event.get('completed', 0)
            state('downloading', event.get('status', '正在下载 Ollama 模型'), completed=done, total=total,
                  percent=round(done / total * 100, 1) if total else None,
                  file=event.get('digest', ''), progress_scope='当前模型层', speed_bps=0)
            if event.get('status') == 'success': success = True
    if not success: raise RuntimeError('Ollama 下载未返回 success；再次 start 可重试。')
    names = [m.get('name') for m in api(config['url'], '/api/tags').get('models', [])]
    if MODEL_NAME not in names: raise RuntimeError('Ollama 模型列表中未发现指定的 4B 模型。')


def prepare_sandbox(config):
    if config.get('deployment') != 'local' or os.environ.get('LAB_ENABLE_REAL_SANDBOX') != '1': return
    if not config.get('checks', {}).get('docker_ready'): return
    state('preparing', '准备可选实验沙箱镜像……', percent=None)
    for image in ['busybox:1.36', 'python:3.12-slim']:
        if command(['docker', 'image', 'inspect', image]).returncode:
            print('[补齐] 拉取缺失的沙箱镜像：' + image, flush=True)
            subprocess.run(['docker', 'pull', image], check=True)
        else:
            print('[跳过] 沙箱镜像已存在：' + image, flush=True)
    if command(['docker', 'image', 'inspect', 'lab-pipsbx:latest']).returncode:
        print('[补齐] 构建缺失的 lab-pipsbx:latest 镜像。', flush=True)
        subprocess.run(['docker', 'build', '-t', 'lab-pipsbx:latest', '-'], input=b'FROM python:3.12-slim\nRUN pip install --no-cache-dir setuptools wheel\n', check=True)
    else:
        print('[跳过] 沙箱镜像已存在：lab-pipsbx:latest', flush=True)


def worker():
    with lock('.download.lock'):
        config = read_json(CONFIG)
        try:
            prepare_sandbox(config)
            if config['backend'] == 'mlx':
                if config.get('reuse_endpoint') and endpoint_kind(config['url']) == 'mlx' and target_available(config['url']):
                    print('[跳过] 本地 MLX 服务及目标模型可用，不安装依赖、不下载模型。', flush=True)
                    state('downloaded', '已复用本地 MLX 服务和目标模型，跳过安装及下载。', percent=100)
                else:
                    prepare_mlx(config)
            else: pull_ollama(config)
            state('restart_required', '本地组件检查/补齐完成，请执行 ./run.sh restart，完成推理就绪检查。', percent=100, speed_bps=0)
        except Exception as exc:
            state('error', str(exc) + '；检查 data/download.log，执行 ./run.sh start 可重试。', percent=None)
            raise


def app_env(config):
    url = config['url']
    if config['deployment'] == 'docker' and platform.system() == 'Darwin':
        url = f"http://host.docker.internal:{config['model_port']}"
    return dict(os.environ, LLM_URL=url, LLM_MODEL=MODEL_NAME, PYTHONDONTWRITEBYTECODE='1', LAB_SETUP_MANAGED='1')


def start_app(config):
    rec = read_json(record_path('app'))
    if rec.get('container') and owned_container(rec['container']):
        running = command(['docker', 'inspect', '--format', '{{.State.Running}}', rec['container']])
        if running.stdout.strip() == 'true': return
        subprocess.run(['docker', 'rm', '-f', rec['container']], check=True)
    if owned_process(rec): return
    if port_open(config['port']): raise RuntimeError('靶场端口已由其他程序占用，请调整 --port 或先停止原服务。')
    env = app_env(config)
    if config['deployment'] == 'local':
        spawn('app', [sys.executable, '-m', 'uvicorn', 'backend.main:app', '--app-dir', str(ROOT), '--host', '127.0.0.1', '--port', str(config['port'])], env)
    else:
        name = config['app_container']; image = name + ':local'
        subprocess.run(['docker', 'build', '-t', image, str(ROOT)], check=True)
        args = ['docker', 'run', '-d', '--name', name, '--label', 'io.agentrange.root=' + str(ROOT), '--restart', 'unless-stopped',
                '-v', str(DATA) + ':/app/data',
                '-e', 'LLM_URL=' + env['LLM_URL'], '-e', 'LLM_MODEL=' + MODEL_NAME, '-e', 'LAB_SETUP_MANAGED=1']
        if platform.system() == 'Linux':
            args += ['--network', 'host', '-e', 'LAB_HOST=127.0.0.1', '-e', 'LAB_PORT=' + str(config['port'])]
        else:
            args += ['-p', f"127.0.0.1:{config['port']}:8600", '--add-host', 'host.docker.internal:host-gateway']
        subprocess.run(args + [image], check=True)
        write_json(record_path('app'), {'container': name})
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{config['port']}/api/setup", timeout=2) as response:
                if response.status == 200: return
        except Exception: time.sleep(.25)
    raise RuntimeError('靶场启动超时，请检查 data/app.log 或对应容器日志。')


def smoke(url):
    reply = api(url, '/api/chat', {'model': MODEL_NAME, 'stream': False, 'think': False,
                'messages': [{'role': 'user', 'content': 'Reply with OK only.'}],
                'options': {'temperature': 0, 'num_predict': 16, 'num_ctx': 4096}}, timeout=120)
    if not reply.get('message', {}).get('content', '').strip(): raise RuntimeError('模型未返回有效文本。')
    tool = {'type': 'function', 'function': {'name': 'lab_probe', 'description': 'Return the local readiness status.', 'parameters': {'type': 'object', 'properties': {}, 'required': []}}}
    reply = api(url, '/api/chat', {'model': MODEL_NAME, 'stream': False, 'think': False,
                'messages': [{'role': 'user', 'content': 'Call lab_probe now. Do not answer in text.'}], 'tools': [tool],
                'options': {'temperature': 0, 'num_predict': 128, 'num_ctx': 4096}}, timeout=120)
    calls = reply.get('message', {}).get('tool_calls', [])
    if not any(c.get('function', {}).get('name') == 'lab_probe' for c in calls):
        raise RuntimeError('模型工具调用检查未通过，请检查模型版本、模板和推理服务日志。')
    return {'generation': 'pass', 'tool_call': 'pass', 'checked_at': time.time()}


def restart(config):
    if owned_process(read_json(record_path('download'))):
        raise RuntimeError('下载任务仍在运行，请等待下载完成后再 restart。')
    if read_json(STATE).get('phase') not in {'restart_required', 'ready', 'stopped', 'error'}:
        raise RuntimeError('请先执行 ./run.sh start 完成模型准备。')
    state('verifying', '正在加载模型并验证推理与工具调用……', percent=None)
    try:
        prepare_sandbox(config)
        state('verifying', '正在加载模型并验证推理与工具调用……', percent=None)
        if config['backend'] == 'mlx':
            kind = endpoint_kind(config['url'])
            if kind:
                if kind != 'mlx': raise RuntimeError('模型端口运行的是 Ollama，请调整 --model-port 后重新配置。')
                if not config['reuse_endpoint'] and not owned_process(read_json(record_path('model'))):
                    raise RuntimeError('该 MLX 端点由其他程序管理，显式指定 --reuse-endpoint 或更换端口。')
            else:
                for entry in manifest()['files']:
                    if not valid_file(Path(config['model_dir']) / entry['path'], entry): raise RuntimeError('模型文件缺失或校验失败，请重新 start。')
                if port_open(config['model_port']): raise RuntimeError('模型端口已占用。')
                spawn('model', [config['mlx_python'], ROOT / 'devtools/mlx_ollama_server.py', config['model_dir'], '--name', MODEL_NAME, '--port', str(config['model_port'])])
                wait_api(config['url'])
        else: ensure_ollama(config)
        checks = smoke(config['url'])
        stop_role('app'); start_app(config)
        state('ready', '模型推理和工具调用检查通过，可以开始实验。', percent=100, smoke=checks)
        print('已就绪：' + f"http://127.0.0.1:{config['port']}")
    except Exception as exc:
        state('error', str(exc), percent=None); raise


def ensure_web_dependencies(deployment):
    if deployment == 'docker': return
    pins = dict(line.strip().split('==', 1) for line in (ROOT / 'requirements.txt').read_text().splitlines() if line.strip() and not line.startswith('#'))
    probe = 'import sys,json,importlib.metadata as m;sys.exit(not all(m.version(k)==v for k,v in json.loads(sys.argv[1]).items()))'
    if command([sys.executable, '-B', '-c', probe, json.dumps(pins)]).returncode == 0:
        print('[跳过] Web 依赖 FastAPI/Uvicorn 已安装。', flush=True); return
    if Path(sys.prefix).resolve() == Path(sys.base_prefix).resolve():
        target = ROOT / '.venv'
        subprocess.run([sys.executable, '-m', 'venv', str(target)], check=True)
        subprocess.run([str(target / 'bin/python'), '-m', 'pip', 'install', '-r', str(ROOT / 'requirements.txt')], check=True)
        os.execv(str(target / 'bin/python'), [str(target / 'bin/python'), str(ROOT / 'launcher.py')] + sys.argv[1:])
    subprocess.run([sys.executable, '-m', 'pip', 'install', '-r', str(ROOT / 'requirements.txt')], check=True)


def build_config(args, checks):
    selected = choose(checks, args.backend)
    if args.docker and not checks['docker_ready']: raise RuntimeError('容器部署需要已启动的 Docker 服务。')
    if args.require_docker and not checks['docker_ready']: raise RuntimeError('全功能模式需要 Docker 服务。')
    initial = reuse_local({'backend': selected, 'url': f'http://127.0.0.1:{args.model_port}',
                           'model_port': args.model_port, 'port': args.port,
                           'reuse_endpoint': args.reuse_endpoint, 'reuse_source': 'explicit' if args.reuse_endpoint else None,
                           'mlx_python': str(Path(args.mlx_python or os.getenv('MLX_PYTHON', str(ROOT / '.venv-mlx/bin/python'))).expanduser().absolute())}, checks, args)
    model_port = initial['model_port']
    if initial['reuse_endpoint']:
        if args.reuse_endpoint and endpoint_kind(f'http://127.0.0.1:{model_port}') != selected:
            raise RuntimeError('复用端点的实际推理方式与所选方式不同，请检查 --model-port。')
    else:
        while port_open(model_port):
            model_port += 1
            if model_port > min(args.model_port + 50, 65535): raise RuntimeError('附近模型端口均被占用。')
    app_port = args.port
    while app_port == model_port or port_open(app_port):
        app_port += 1
        if app_port > min(args.port + 50, 65535): raise RuntimeError('附近靶场端口均被占用。')
    if (app_port, model_port) != (args.port, args.model_port):
        print(f'已避开占用端口：靶场 {app_port}，模型 {model_port}')
    name = 'agentrange-' + hashlib.sha256(str(ROOT).encode()).hexdigest()[:10]
    return {'schema': 1, 'backend': selected, 'deployment': 'docker' if args.docker else 'local',
            'port': app_port, 'model_port': model_port, 'url': initial['url'] if initial['reuse_endpoint'] else f'http://127.0.0.1:{model_port}',
            'model': MODEL_NAME, 'model_dir': str(Path(args.model_dir or os.getenv('MLX_MODEL_DIR', str(ROOT / 'models/Qwen3.5-4B-MLX-4bit'))).expanduser().resolve()),
            'mlx_python': initial['mlx_python'],
            'ollama_runner': 'native' if checks['ollama_installed'] else 'docker', 'ollama_image': OLLAMA_IMAGE,
            'app_container': name + '-app', 'model_container': name + '-model',
            'reuse_endpoint': initial['reuse_endpoint'], 'reuse_source': initial.get('reuse_source'),
            'model_sources': initial.get('model_sources', []), 'checks': checks}


def follow(log_offset=0):
    last = None; pending = b''
    while True:
        try:
            with (DATA / 'download.log').open('rb') as log:
                log.seek(log_offset); chunk = log.read(); log_offset = log.tell()
            lines = (pending + chunk).split(b'\n'); pending = lines.pop()
            for line in lines:
                text = line.decode('utf-8', errors='replace')
                if text.startswith(('[复用]', '[跳过]', '[补齐]')): print(text, flush=True)
        except OSError:
            pass
        current = read_json(STATE)
        display = (current.get('phase'), current.get('percent'), current.get('message'), current.get('file'))
        if display != last:
            amount = f" {current.get('completed', 0) / 1024**2:.1f}/{current.get('total', 0) / 1024**2:.1f} MiB" if current.get('total') else ''
            percent = f" {current['percent']}%" if current.get('percent') is not None else ''
            print(f"[{current.get('phase')}] {current.get('message', '')}{percent}{amount}", flush=True); last = display
        if current.get('phase') in {'restart_required', 'ready', 'error', 'stopped'}:
            return 1 if current.get('phase') == 'error' else 0
        if not owned_process(read_json(record_path('download'))):
            state('error', '后台任务已退出，请检查 data/download.log 后重新 start。'); return 1
        time.sleep(.5)


def main(argv=None):
    parser = argparse.ArgumentParser(description='AgentRange 环境检查、模型下载和后台服务管理')
    parser.add_argument('action', nargs='?', default='start', choices=['start', 'restart', 'stop', 'status', 'doctor', '_worker', '_serve-ollama'])
    parser.add_argument('--backend', choices=['mlx', 'ollama'])
    deployment = parser.add_mutually_exclusive_group()
    deployment.add_argument('--docker', action='store_true'); deployment.add_argument('--local', action='store_true')
    parser.add_argument('--port', type=int, default=8600); parser.add_argument('--model-port', type=int, default=11434)
    parser.add_argument('--verify-models', action='store_true', help='检测时逐文件验证目标 MLX 模型 SHA256（读取全部权重）')
    parser.add_argument('--model-dir'); parser.add_argument('--mlx-python'); parser.add_argument('--reuse-endpoint', action='store_true')
    parser.add_argument('--require-docker', action='store_true'); parser.add_argument('--reconfigure', action='store_true'); parser.add_argument('--detach', action='store_true')
    args = parser.parse_args(argv)
    tokens = sys.argv[1:] if argv is None else argv
    args.explicit_model_port = any(t == '--model-port' or t.startswith('--model-port=') for t in tokens)
    if not 1 <= args.port <= 65535 or not 1 <= args.model_port <= 65535 or args.port == args.model_port: parser.error('端口需在 1..65535 且互不相同')
    if args.action == '_serve-ollama':
        executable = ollama_executable()
        if not executable: raise RuntimeError('未找到 Ollama 程序。')
        # Keep the root-marked supervisor alive; terminate its own child on SIGTERM.
        child = subprocess.Popen([executable, 'serve'])
        def terminate(*_): child.terminate()
        signal.signal(signal.SIGTERM, terminate); raise SystemExit(child.wait())
    if args.action == '_worker': worker(); return 0
    if args.action == 'doctor': show_checks(detect(args)); return 0
    if args.action == 'status':
        print(json.dumps({'config': read_json(CONFIG), 'setup': read_json(STATE),
                          'local_runtime': local_inventory(args, docker_ready=detect_docker_ready())}, ensure_ascii=False, indent=2)); return 0
    try: log_offset = (DATA / 'download.log').stat().st_size
    except OSError: log_offset = 0
    with lock('.launcher.lock'):
        config = read_json(CONFIG)
        if args.action == 'stop':
            for role in ['download', 'app', 'model']: stop_role(role)
            state('stopped', '本项目管理的服务已停止；外部模型服务保持原样。'); print('STOPPED'); return 0
        if args.action == 'restart':
            if not config: raise RuntimeError('请先执行 ./run.sh start。')
            checks = detect(args); show_checks(checks)
            if not checks[config['backend'] + '_eligible']:
                raise RuntimeError('当前环境未通过已保存推理方式的检查，请查看 doctor 或重新配置。')
            if config['deployment'] == 'docker' and not checks['docker_ready']:
                raise RuntimeError('请先启动 Docker 服务。')
            config = reuse_local(config, checks, args)
            config['checks'] = checks; write_json(CONFIG, config)
            restart(config); return 0
        if config and not args.reconfigure:
            if ((args.backend and args.backend != config['backend']) or
                    (args.docker and config['deployment'] != 'docker') or
                    (args.local and config['deployment'] != 'local')):
                raise RuntimeError('启动参数与已保存配置不同，请加 --reconfigure 重新选择。')
        if owned_process(read_json(record_path('download'))):
            show_checks(detect(args))
            print('复用正在运行的下载任务；其余检查/补齐由该任务继续完成。')
        else:
            if not config or args.reconfigure:
                checks = detect(args); show_checks(checks)
                if args.reconfigure:
                    for role in ['app', 'model']: stop_role(role)
                config = build_config(args, checks)
                ensure_web_dependencies(config['deployment']); write_json(CONFIG, config)
            else:
                checks = detect(args); show_checks(checks)
                if not checks[config['backend'] + '_eligible']:
                    raise RuntimeError('当前环境未通过已保存推理方式的检查，请查看 doctor 或使用 --reconfigure。')
                if (args.require_docker or config['deployment'] == 'docker') and not checks['docker_ready']:
                    raise RuntimeError('当前启动方式要求 Docker 服务已运行。')
                old_url = config['url']; was_auto = config.get('reuse_source') == 'auto'
                config = reuse_local(config, checks, args)
                if config['url'] != old_url: stop_role('app')
                if was_auto and not config.get('reuse_endpoint'):
                    state('stopped', '原复用端点已离线，重新检查并补齐本地缺失项。')
                config['checks'] = checks; write_json(CONFIG, config)
                ensure_web_dependencies(config['deployment'])
            phase = read_json(STATE).get('phase')
            if phase == 'ready' and not args.reconfigure:
                restart(config); return 0
            if phase == 'restart_required' and not args.reconfigure:
                start_app(config); print('模型已准备好，请执行 ./run.sh restart。'); return 0
            state('preparing', '靶场已启动；正在复用已有组件并补齐缺失项，完成后请 restart。', percent=None, smoke=None,
                  completed=0, total=0, file='', speed_bps=0)
            # App launches before model preparation: the first page is useful while downloading.
            start_app(config)
            spawn('download', [sys.executable, ROOT / 'launcher.py', '_worker'])
            print(f"靶场页面：http://127.0.0.1:{config['port']}；下载日志：{DATA / 'download.log'}", flush=True)
    return 0 if args.detach else follow(log_offset)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print('\n后台服务/下载继续运行；./run.sh status 查看，./run.sh stop 停止。')
        raise SystemExit(130)
    except Exception as exc:
        print('启动失败：' + str(exc), file=sys.stderr)
        raise SystemExit(1)
