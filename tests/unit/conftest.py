# GNU General Public License v3.0+

"""Make ansible_collections.pqc.ansible importable under pytest."""

import os
import sys
import types

_UNIT_DIR = os.path.dirname(os.path.abspath(__file__))
_COLLECTION_ROOT = os.path.abspath(os.path.join(_UNIT_DIR, '..', '..'))


def _ensure_package(name, path):
    module = sys.modules.get(name)
    if module is None:
        module = types.ModuleType(name)
        module.__package__ = name
        module.__path__ = [path] if path else []
        sys.modules[name] = module
    elif path and path not in getattr(module, '__path__', []):
        module.__path__.append(path)
    return module


def _ensure_collection_on_path():
    parts = _COLLECTION_ROOT.split(os.sep)
    if 'ansible_collections' in parts:
        index = parts.index('ansible_collections')
        parent = os.sep.join(parts[:index]) or os.sep
        if parent not in sys.path:
            sys.path.insert(0, parent)
        return

    _ensure_package('ansible_collections', '')
    _ensure_package('ansible_collections.pqc', '')
    _ensure_package('ansible_collections.pqc.ansible', _COLLECTION_ROOT)
    _ensure_package(
        'ansible_collections.pqc.ansible.plugins',
        os.path.join(_COLLECTION_ROOT, 'plugins'),
    )
    _ensure_package(
        'ansible_collections.pqc.ansible.plugins.module_utils',
        os.path.join(_COLLECTION_ROOT, 'plugins', 'module_utils'),
    )


_ensure_collection_on_path()
