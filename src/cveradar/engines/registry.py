"""Detector registry.

Detectors self-register with ``@register`` at import time. ``load_builtin``
imports the ``cveradar.detectors`` package, which is the only place that needs
to know the full list of shipped modules.
"""

from __future__ import annotations

import importlib
import pkgutil
from collections.abc import Iterable

from .base import Detector

__all__ = [
    "all_detectors",
    "for_cve",
    "for_product",
    "get",
    "load_builtin",
    "names",
    "register",
]

_REGISTRY: dict[str, type[Detector]] = {}
_PACKAGE = "cveradar.detectors"
_loaded = False


def register(cls: type[Detector]) -> type[Detector]:
    """Class decorator that validates the contract and adds ``cls``.

    ``cve_ids`` may be empty: product-driven detectors such as ``generic-cpe``
    are handed the record they should evaluate and take the identifier from
    it. They must instead declare ``products`` so the CLI can route to them.
    """
    if not getattr(cls, "name", ""):
        raise ValueError(f"{cls.__name__} must define a non-empty name")
    cve_ids = getattr(cls, "cve_ids", ())
    is_wildcard = getattr(cls, "wildcard", False)
    if not cve_ids and not is_wildcard and not getattr(cls, "products", ()):
        raise ValueError(f"{cls.__name__} must declare cve_ids, products, or wildcard")
    if cls.name in _REGISTRY and _REGISTRY[cls.name] is not cls:
        raise ValueError(f"duplicate detector name: {cls.name}")
    _REGISTRY[cls.name] = cls
    return cls


def load_builtin(force: bool = False) -> None:
    """Import every module in ``cveradar.detectors`` so decorators run."""
    global _loaded
    if _loaded and not force:
        return
    package = importlib.import_module(_PACKAGE)
    for info in pkgutil.iter_modules(package.__path__):
        if info.name.startswith("_"):
            continue
        importlib.import_module(f"{_PACKAGE}.{info.name}")
    _loaded = True


def all_detectors(autoload: bool = True) -> list[type[Detector]]:
    if autoload:
        load_builtin()
    return sorted(_REGISTRY.values(), key=lambda d: d.name)


def names(autoload: bool = True) -> list[str]:
    return [d.name for d in all_detectors(autoload)]


def get(name: str, autoload: bool = True) -> type[Detector]:
    if autoload:
        load_builtin()
    try:
        return _REGISTRY[name]
    except KeyError:
        known = ", ".join(sorted(_REGISTRY)) or "<none>"
        raise KeyError(f"unknown detector {name!r}; known: {known}") from None


def for_cve(cve_id: str, autoload: bool = True) -> list[type[Detector]]:
    cve_id = cve_id.strip().upper()
    return [d for d in all_detectors(autoload) if cve_id in d.cve_ids]


def for_product(product: str, autoload: bool = True) -> list[type[Detector]]:
    product = product.strip().lower()
    found: list[type[Detector]] = []
    for detector in all_detectors(autoload):
        tokens: Iterable[str] = getattr(detector, "products", ())
        if product in {t.lower() for t in tokens}:
            found.append(detector)
    return found
