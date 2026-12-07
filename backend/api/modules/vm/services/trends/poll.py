"""Poll only the collector's configured sources, then join their jobs before delivery."""
from collections import deque
from dataclasses import dataclass
from time import monotonic, sleep

from api.jobs import JobCancelled, JobHandle

from .client import CollectorClient, CollectorError, SourceBusy, SourceUnavailable


@dataclass
class SourcePoll:
    total: int | None = None
    succeeded: int = 0
    partial: int = 0
    failed: int = 0

    @property
    def finished(self) -> int:
        return self.succeeded + self.partial + self.failed

    def summary(self) -> str:
        if self.total is None:
            return "Список источников не получен"
        return (f"Опрос источников {self.finished}/{self.total} "
                f"(успешно {self.succeeded}, частично {self.partial}, с ошибкой {self.failed})")


def poll_enabled(client: CollectorClient, handle: JobHandle, counts: SourcePoll) -> None:
    info = client.info()
    if "scopes" in info and "sources:write" not in info["scopes"]:
        raise CollectorError("Для опроса источников токену сборщика нужно право sources:write")
    sources = client.sources()["items"]
    waiting = deque(dict.fromkeys(source["id"] for source in sources if source["enabled"] and not source.get("retired")))
    counts.total = len(waiting)
    handle.stage("collecting", total=counts.total, message=counts.summary())
    # The collector owns four worker slots, including its own scheduled collections.
    active: dict[str, str] = {}
    last_progress = monotonic()
    while waiting or active:
        if handle.cancelled():
            raise JobCancelled()
        before = (len(waiting), counts.finished)
        for source_id, job_id in list(active.items()):
            try:
                job = client.collection_job(job_id)
                if job["source_id"] != source_id:
                    raise CollectorError("сборщик вернул задание другого источника")
                state = job["state"]
            except SourceUnavailable:
                state = "failed"
            if state in {"running", "queued", "pending"}:
                continue
            if state in {"done", "succeeded"}:
                counts.succeeded += 1
            elif state == "partial":
                counts.partial += 1
            elif state in {"failed", "cancelled"}:
                counts.failed += 1
            else:
                raise CollectorError("сборщик вернул неизвестный статус опроса")
            del active[source_id]
        while waiting and len(active) < 4:
            source_id = waiting[0]
            try:
                active[source_id] = client.collect(source_id)
            except SourceBusy:
                existing = client.active_collection(source_id)
                if existing is None:
                    waiting.rotate(-1)
                    break
                active[source_id] = existing
            except SourceUnavailable:
                counts.failed += 1
            waiting.popleft()
        if before != (len(waiting), counts.finished):
            last_progress = monotonic()
            handle.tick(counts.finished, message=counts.summary(), total=counts.total)
        elif monotonic() - last_progress >= 3600:
            raise CollectorError("Сборщик час не завершал задания и не принимал новые источники")
        if waiting or active:
            sleep(2)
