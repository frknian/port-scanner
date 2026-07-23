"""Abstract scanner interface and shared result model."""

from __future__ import annotations

import socket
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable

from ..utils.validators import MAX_THREADS


@dataclass
class PortResult:
    """Holds the scan outcome for a single port."""

    port: int
    protocol: str
    state: str  # open | closed | filtered | open|filtered
    service: str = "unknown"
    banner: str = ""


@dataclass
class ScanStats:
    """Aggregated state counters for a complete scan run."""

    total: int = 0
    open: int = 0
    closed: int = 0
    filtered: int = 0

    def record(self, result: PortResult) -> None:
        """Fold one port result into the counters."""
        if result.state == "open":
            self.open += 1
        elif result.state == "closed":
            self.closed += 1
        else:  # filtered | open|filtered
            self.filtered += 1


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
        if timeout <= 0:
            raise ValueError("Timeout must be greater than zero")
        if not 1 <= threads <= MAX_THREADS:
            raise ValueError(f"Threads must be between 1 and {MAX_THREADS}")
        self.target = target
        self.timeout = timeout
        self.threads = threads
        self.family = family
        self.stats = ScanStats()

    @abstractmethod
    def scan_port(self, port: int) -> PortResult:
        """Scan a single port and return its result."""

    def scan(
        self,
        ports: list[int],
        on_result: Callable[[PortResult], None] | None = None,
        on_progress: Callable[[], None] | None = None,
    ) -> list[PortResult]:
        """Scan many ports concurrently. Returns only noteworthy results.

        ``on_result`` fires for every reportable (open) port, while
        ``on_progress`` fires for every finished port and can be used to
        drive a progress indicator. Per-state counters are exposed on
        ``self.stats`` once the scan completes.
        """
        results: list[PortResult] = []
        self.stats = ScanStats(total=len(ports))
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            futures = {pool.submit(self.scan_port, p): p for p in ports}
            for future in as_completed(futures):
                result = future.result()
                if result is not None:
                    self.stats.record(result)
                    if self.is_reportable(result):
                        results.append(result)
                        if on_result:
                            on_result(result)
                if on_progress:
                    on_progress()
        return sorted(results, key=lambda r: r.port)

    @staticmethod
    def is_reportable(result: PortResult) -> bool:
        """Only open (or possibly open) ports are worth reporting."""
        return "open" in result.state
