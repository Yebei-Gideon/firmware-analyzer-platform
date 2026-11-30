# src/firmware_analyzer/api/worker.py
from redis import Redis
from rq import Worker
from firmware_analyzer.common.config import get_settings


def main() -> None:
    settings = get_settings()
    conn = Redis.from_url(settings.redis_url)
    worker = Worker([settings.fa_queue_name], connection=conn)
    worker.work(with_scheduler=False)


if __name__ == "__main__":
    main()
