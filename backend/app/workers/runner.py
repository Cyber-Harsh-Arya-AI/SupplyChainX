import os
import secrets

from redis import Redis
from rq import Queue, Worker
from rq.serializers import JSONSerializer
from app.core.config import get_settings

# The worker loads shared settings but never authenticates users. Give its unused
# JWT setting an ephemeral process-local value so the auth secret stays API-only.
os.environ.setdefault("JWT_SECRET_KEY", secrets.token_urlsafe(48))


def main() -> None:
    settings = get_settings()
    connection = Redis.from_url(settings.redis_url.get_secret_value())
    queue = Queue("ingestion", connection=connection, serializer=JSONSerializer)
    Worker([queue], connection=connection, serializer=JSONSerializer).work(with_scheduler=False)


if __name__ == "__main__":
    main()
