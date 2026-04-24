from __future__ import annotations

from dataclasses import dataclass
from threading import Event
from typing import Protocol

from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    ProgressColumn,
    SpinnerColumn,
    Task,
    TaskID,
    TimeElapsedColumn,
    TextColumn,
    TimeRemainingColumn,
)
from rich.text import Text


class ScanObserver(Protocol):
    def on_stage_started(
        self, stage: str, total: int | None = None, detail: str | None = None
    ) -> None: ...

    def on_stage_progress(
        self,
        stage: str,
        completed: int,
        total: int | None = None,
        detail: str | None = None,
    ) -> None: ...

    def on_stage_finished(self, stage: str, detail: str | None = None) -> None: ...


class NullObserver:
    def on_stage_started(
        self, stage: str, total: int | None = None, detail: str | None = None
    ) -> None:
        return None

    def on_stage_progress(
        self,
        stage: str,
        completed: int,
        total: int | None = None,
        detail: str | None = None,
    ) -> None:
        return None

    def on_stage_finished(self, stage: str, detail: str | None = None) -> None:
        return None


class CountOrStatusColumn(ProgressColumn):
    def render(self, task: Task) -> Text:
        if task.fields.get("indeterminate"):
            if task.finished:
                return Text("done", style="green")
            return Text("")
        return Text(f"{int(task.completed)}/{int(task.total)}")


class DetailColumn(ProgressColumn):
    def render(self, task: Task) -> Text:
        detail = task.fields.get("detail")
        if not detail:
            return Text("")
        style = "green" if task.finished and task.fields.get("indeterminate") else "dim"
        return Text(str(detail), style=style)


@dataclass
class RichProgressObserver:
    console: Console

    def __post_init__(self) -> None:
        self._stopped = Event()
        self.progress = Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]{task.description}"),
            BarColumn(),
            CountOrStatusColumn(),
            DetailColumn(),
            TimeElapsedColumn(),
            TimeRemainingColumn(),
            console=self.console,
            transient=True,
        )
        self._tasks: dict[str, TaskID] = {}
        self.progress.start()

    def on_stage_started(
        self, stage: str, total: int | None = None, detail: str | None = None
    ) -> None:
        if stage in self._tasks:
            return
        self._tasks[stage] = self.progress.add_task(
            stage,
            total=total if total is not None else None,
            detail=detail or "",
            indeterminate=total is None,
        )

    def on_stage_progress(
        self,
        stage: str,
        completed: int,
        total: int | None = None,
        detail: str | None = None,
    ) -> None:
        task_id = self._tasks.get(stage)
        if task_id is None:
            self.on_stage_started(stage, total, detail)
            task_id = self._tasks[stage]
        if total is not None:
            self.progress.update(task_id, total=total)
        self.progress.update(
            task_id,
            completed=completed,
            detail=detail or self.progress.tasks[task_id].fields.get("detail", ""),
        )

    def on_stage_finished(self, stage: str, detail: str | None = None) -> None:
        task_id = self._tasks.get(stage)
        if task_id is None:
            return
        task = self.progress.tasks[task_id]
        if task.fields.get("indeterminate"):
            self.progress.update(task_id, total=1, completed=1, detail=detail or "done")
        elif task.total is not None:
            self.progress.update(task_id, completed=task.total)

    def stop(self) -> None:
        if self._stopped.is_set():
            return
        self.progress.stop()
        self._stopped.set()
