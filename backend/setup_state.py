"""Read-only, fail-closed readiness projection for the local installation wizard."""
import json
import os
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / 'data'
PHASES = {'preparing', 'downloading', 'downloaded', 'restart_required', 'verifying', 'ready', 'error', 'stopped'}


def status():
    managed = os.getenv('LAB_SETUP_MANAGED') == '1' or (DATA / 'runtime.json').exists()
    if not managed:
        return {'managed': False, 'phase': 'unmanaged', 'message': '', 'ready': None}
    try:
        value = json.loads((DATA / 'setup-state.json').read_text())
        if not isinstance(value, dict) or value.get('phase') not in PHASES:
            raise ValueError('Unknown phase')
    except (OSError, ValueError, TypeError):
        return {'managed': True, 'phase': 'error', 'message': '启动状态尚未就绪，请执行 ./run.sh start。', 'ready': False}
    result = {key: value.get(key) for key in ['phase', 'message', 'percent', 'completed', 'total', 'speed_bps', 'progress_scope', 'file', 'updated']}
    result.update(managed=True, ready=value['phase'] == 'ready', restart_command='./run.sh restart')
    return result


def blocked_message():
    current = status()
    if current['managed'] and not current['ready']:
        return current['message'] or '模型尚未就绪，请等待下载完成后执行 ./run.sh restart。'
    return None
