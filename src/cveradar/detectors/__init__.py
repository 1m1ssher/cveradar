"""Shipped detectors, discovered by :func:`cveradar.engines.registry.load_builtin`.

Every module in this package self-registers at import time: the class decorator
``@register`` inserts the detector into the registry, and ``load_builtin`` walks
this package with ``pkgutil.iter_modules``. There is no manifest to keep in
sync, so adding a module is the whole installation step, and a module that
fails to import fails loudly instead of silently dropping a detector from a
scan.

Nothing is imported here on purpose. Importing the submodules from this file
would register every detector as a side effect of ``import cveradar.detectors``,
which hides import cycles and defeats the explicit ``load_builtin`` gate.
"""
