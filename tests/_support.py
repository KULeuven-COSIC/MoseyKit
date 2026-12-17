"""Import helpers shared by the artefact's unit tests.

The shipped tools are top-level scripts inside numbered component
directories, not an installed package, and two components can hold a module of
the same name (``heartbeat.py`` appears twice). Importing them by inserting a
component directory on ``sys.path`` and using a plain ``import`` therefore
risks one component shadowing another. Every test in this directory instead
loads a module from its explicit file path under a unique internal name, which
is what ``load`` does.

One shipped module, ``03_election/matrix.py``, imports ``scapy`` at module
scope. The package ships a stub at ``10_offline_harness/stubs`` whose
``sendp`` refuses to transmit, and ``load`` puts that directory on
``sys.path`` before importing anything, so no test can reach a radio even by
accident and no third-party package needs installing.

REQUIREMENTS
    Python 3.9 or later. Standard library only. No hardware, no network
    beyond loopback, no third-party package.
"""

import importlib.util
import os
import sys

# Importing a shipped tool from its file path would otherwise drop a
# __pycache__ directory beside it, adding build artefacts to a package a
# reviewer is about to check the contents of. Nothing here is imported often
# enough for the cached bytecode to be worth that.
sys.dont_write_bytecode = True

#: The artefact package root: the directory holding 01_corpus and the rest.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: The stub directory whose scapy refuses to transmit. Placed on sys.path by
#: load() before any shipped module is imported.
STUBS = os.path.join(ROOT, "10_offline_harness", "stubs")

_CACHE = {}


def _ensure_stubs():
    """Put the offline harness's stub directory at the front of sys.path.

    Returns:
        None. Idempotent: repeated calls leave sys.path unchanged after the
        first.
    """
    if STUBS not in sys.path:
        sys.path.insert(0, STUBS)


def load(component, module):
    """Import one shipped module from its file path, under a unique name.

    Args:
        component: the component directory, for example "03_election".
        module: the module's basename without ".py", for example "matrix".

    Returns:
        The imported module object. Repeated calls for the same pair return
        the same object, so a test file that loads a module several times
        pays the import cost once.

    Raises:
        unittest.SkipTest is never raised here; a missing file raises
        ImportError, because a shipped tool that is absent is a packaging
        fault the suite should report rather than skip.
    """
    key = (component, module)
    if key in _CACHE:
        return _CACHE[key]
    _ensure_stubs()
    path = os.path.join(ROOT, component, module + ".py")
    if not os.path.exists(path):
        raise ImportError("%s is not in this package" % path)
    stem = "".join(c if c.isalnum() else "_" for c in component).strip("_")
    name = "mosey_%s_%s" % (stem or "root", module)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError("cannot build an import spec for %s" % path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    _CACHE[key] = mod
    return mod
