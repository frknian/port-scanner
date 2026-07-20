"""Abstract scanner interface and shared result model."""

from __future__ import annotations

import socket
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable


@dataclass
class PortResult:
    """Holds the scan outcome for a single port."""

    port: int
    protocol: str
    state: str  # open | closed | filtered | open|filtered
    service: str = "unknown"
    banner: str = ""


class BaseScanner(ABC):
    """Common interface for all scanner implementations."""

    protocol: str = "tcp"

    def __init__(
        self,
        target: str,
        timeout: float = 1.0,
        threads: int = 100,
        family: socket.AddressFamily = socket.AF_INET,
    ):
        self.target = target
        self.timeout = timeout
        self.threads = threads
        self.family = family

    @abstractmethod
    def scan_port(self, port: int) -> PortResult:
        """Scan a single port and return its result."""

    def scan(
        self,
        ports: list[int],
        on_result: Callable[[PortResult], None] | None = None,
    ) -> list[PortResult]:
        """Scan many ports concurrently. Returns only noteworthy results."""
        results: list[PortResult] = []
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            futures = {pool.submit(self.scan_port, p): p for p in ports}
            for future in as_completed(futures):
                result = future.result()
                if result is not None and self.is_reportable(result):
                    results.append(result)
                    if on_result:
                        on_result(result)
        return sorted(results, key=lambda r: r.port)

    @staticmethod
    def is_reportable(result: PortResult) -> bool:
        """Only open (or possibly open) ports are worth reporting."""
        return "open" in result.state
