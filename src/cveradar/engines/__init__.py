"""Scan engines: the detector contract and the registry."""

from __future__ import annotations

from .base import Detector, DetectorOptions, budget
from .registry import (
    all_detectors,
    for_cve,
    for_product,
    get,
    load_builtin,
    names,
    register,
)

__all__ = [
    "Detector",
    "DetectorOptions",
    "all_detectors",
    "budget",
    "for_cve",
    "for_product",
    "get",
    "load_builtin",
    "names",
    "register",
]
