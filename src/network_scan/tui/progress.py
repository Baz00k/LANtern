from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskID, TextColumn, TimeRemainingColumn


class ScanObserver(Protocol):
    def on_stage_started(self, stage: str, total: int | None = None) -> None: ...

    def on_stage_progress(self, stage: str, completed: int, total: int | None = None) -> None: ...

    def on_stage_finished(self, stage: str) -> None: ...


class NullObserver:
    def on_stage_started(self, stage: str, total: int | None = None) -> None:
        return None

    def on_stage_progress(self, stage: str, completed: int, total: int | None = None) -> None:
        return None

    def on_stage_finished(self, stage: str) -> None:
        return None


@dataclass
class RichProgressObserver:
    console: Console

    def __post_init__(self) -> None:
        self.progress = Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            TimeRemainingColumn(),
            console=self.console,
            transient=True,
        )
        self._tasks: dict[str, TaskID] = {}
        self.progress.start()

    def on_stage_started(self, stage: str, total: int | None = None) -> None:
        if stage in self._tasks:
            return
        self._tasks[stage] = self.progress.add_task(stage, total=total if total is not None else None)

    def on_stage_progress(self, stage: str, completed: int, total: int | None = None) -> None:
        task_id = self._tasks.get(stage)
        if task_id is None:
            self.on_stage_started(stage, total)
            task_id = self._tasks[stage]
        if total is not None:
            self.progress.update(task_id, total=total)
        self.progress.update(task_id, completed=completed)

    def on_stage_finished(self, stage: str) -> None:
        task_id = self._tasks.get(stage)
        if task_id is None:
            return
        task = self.progress.tasks[task_id]
        if task.total is not None:
            self.progress.update(task_id, completed=task.total)

    def stop(self) -> None:
        self.progress.stop()
