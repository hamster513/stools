from dataclasses import asdict, dataclass
from typing import Any

from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.orm import Session

from api.modules.vm.models import VmJob
from api.modules.vm.services.jobs import active_job, fail_job, run_job, start_job
from api.modules.vm.trend_models import VmTrendIngestState

from ..remote_settings import FILES_ONLY, load_remote_settings
from ..remote_transport import RemoteClient
from .analyze import process_pending
from .bundle import import_bundle
from .client import CollectorClient, CollectorCursorExpired, CollectorError
from .ingest import apply_page, apply_snapshot_page
from .poll import SourcePoll, poll_enabled
from .settings import OFFLINE_MESSAGE, load_connection


class TrendSyncBusy(HTTPException):
    def __init__(self) -> None:
        super().__init__(409, "получение трендов уже выполняется")


@dataclass
class Delivery:
    changes: int = 0
    publications: int = 0
    snapshot_records: int = 0
    snapshot_publications: int = 0
    snapshot_used: bool = False
    received: bool = False

    def record(self, page: dict, after: int, *, snapshot: bool = False) -> None:
        events = [event for event in page["events"] if event["seq"] > after]
        publications = sum(event["entity_type"] == "publication" for event in events)
        if snapshot:
            self.snapshot_records += len(events)
            self.snapshot_publications += publications
        else:
            self.changes += len(events)
            self.publications += publications

    def summary(self) -> str:
        if self.received and not self.snapshot_used and not self.changes:
            return "У сборщика нет новых данных"
        delta = f"Изменений получено {self.changes}, из них по публикациям {self.publications}"
        if self.snapshot_used:
            return f"Записей из снимка {self.snapshot_records}, из них публикаций {self.snapshot_publications}. {delta}"
        return delta


def start_trend_sync(db: Session, started_by: Any, submit: Any, reset: bool = False,
                     *, collect_sources: bool = False) -> int:
    connection = load_connection(db)
    if connection.mode == "offline":
        raise HTTPException(409, OFFLINE_MESSAGE)
    route = load_remote_settings(db).mode
    if route == "files":
        raise HTTPException(409, FILES_ONLY)
    if route == "direct" and not connection.configured:
        raise HTTPException(400, "настройте подключение к сборщику")
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext('vm_trend_start'))"))
    if active_job(db, ("trends_sync", "trends_import")):
        raise TrendSyncBusy()
    job_id = start_job(db, "trends_sync", started_by, "Получение внешних сигналов")
    def work(session: Session, handle: Any) -> Any:
        # A queued job may start after the operator switched the saved mode.
        current = load_connection(session, refresh=True)
        def check_mode():
            if load_remote_settings(session).mode != route:
                raise CollectorError("Способ получения обновлений изменился. Повторите запуск.")
            if load_connection(session, refresh=True).mode == "offline":
                raise CollectorError(OFFLINE_MESSAGE)
        sources = SourcePoll() if collect_sources else None
        delivery = Delivery()
        def save(status: str) -> None:
            job = session.get(VmJob, job_id)
            assert job is not None
            summary = delivery.summary()
            if sources is not None:
                summary = f"{sources.summary()}. {summary}"
            job.result = {**asdict(delivery), "sources": asdict(sources) if sources is not None else None,
                          "status": status, "summary": summary}
            job.message = summary
            session.commit()
        try:
            check_mode()
            if route == "server":
                with RemoteClient(session) as mirror:
                    entry = mirror.entries("trends")[-1]
                    state = session.get(VmTrendIngestState, 1)
                    if (not reset and state and state.active_generation == state.generation
                            and mirror.is_applied("trends", entry, generation=state.generation)):
                        delivery.received = True
                    else:
                        handle.stage("receiving", message="Получение публикаций с сервера обновлений")
                        archive = mirror.download(entry)
                        check_mode()
                        import_bundle(session, archive, reset=reset, delivery=delivery)
                        handle.stage("analyzing", message="Анализ внешних сигналов")
                        process_pending(session)
                        state = session.get(VmTrendIngestState, 1, populate_existing=True)
                        if state is None:
                            raise CollectorError("Сервер передал пустой пакет трендов")
                        mirror.mark_applied("trends", entry, generation=state.generation)
                        delivery.received = True
                    sources = None
                    save("done")
                    return
            with CollectorClient(current.unsealed()) as client:
                client.before_request = check_mode
                if sources is not None:
                    poll_enabled(client, handle, sources)
                receive_changes(session, client, handle, reset=reset, delivery=delivery)
                handle.stage("analyzing", message="Анализ внешних сигналов")
                process_pending(session)
        except Exception:
            session.rollback()
            save("incomplete")
            raise
        if sources and sources.total and sources.failed == sources.total:
            save("failed")
            raise CollectorError("Все источники завершили опрос с ошибкой")
        save("partial" if sources and (sources.failed or sources.partial) else "done")
    try:
        submit(lambda: run_job(job_id, work))
    except Exception:
        fail_job(db, job_id, "не удалось запустить получение трендов")
        raise
    return job_id


def receive_changes(session: Session, client: Any, handle: Any, *, reset: bool = False,
                    delivery: Delivery | None = None) -> None:
    """Recover expired cursors using a frozen snapshot, then receive its following deltas."""
    delivery = delivery if delivery is not None else Delivery()
    for attempt in range(3):
        info = client.info()
        state = session.get(VmTrendIngestState, 1)
        offline = state is not None and state.collector_id == "offline-news-archives"
        if state and not reset and not offline and (state.collector_id, state.epoch) != (info['collector_id'], info['epoch']):
            raise ValueError("изменилась история сборщика, требуется полная синхронизация")
        cursor = 0 if reset or offline or state is None else state.cursor
        snapshot = info.get('snapshot_supported') and (reset or offline or state is None or state.snapshot_id or cursor < info.get('cursor_floor', 0))
        try:
            if snapshot:
                continuing = bool(state and state.snapshot_id and not reset and not offline)
                snapshot_id = state.snapshot_id if continuing else client.create_snapshot()['snapshot_id']
                if not continuing:
                    # A new generation replaces any pages from an expired snapshot.
                    delivery.snapshot_records = delivery.snapshot_publications = 0
                    delivery.changes = delivery.publications = 0
                delivery.snapshot_used = True
                cursor = state.cursor if continuing else 0
                first = not continuing
                handle.stage('receiving', message='Восстановление из снимка сборщика')
                while True:
                    page = client.snapshot_page(snapshot_id, cursor)
                    after = cursor
                    cursor = apply_snapshot_page(session, page, reset=first)
                    delivery.record(page, after, snapshot=True)
                    first = False
                    handle.tick(cursor, total=page['until_seq'])
                    if not page['has_more']:
                        cursor = page['baseline_seq']
                        break
                info = client.info()
            until = info['last_seq']
            handle.stage('receiving', message='Получение публикаций')
            first = True
            while True:
                page = client.changes(cursor, until)
                after = cursor
                cursor = apply_page(session, page, reset=reset and first and not snapshot)
                delivery.record(page, after)
                first = False
                handle.tick(cursor, total=until)
                if not page['has_more']:
                    delivery.received = True
                    return
        except CollectorCursorExpired:
            if not info.get('snapshot_supported') or attempt == 2:
                raise
            reset = True
    raise ValueError('не удалось восстановить синхронизацию')
