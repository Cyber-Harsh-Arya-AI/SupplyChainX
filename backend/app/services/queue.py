from redis import Redis
from rq import Queue
from rq.serializers import JSONSerializer

from app.core.config import get_settings


def get_ingestion_queue() -> Queue:
    settings = get_settings()
    connection = Redis.from_url(settings.redis_url.get_secret_value())
    return Queue("ingestion", connection=connection, serializer=JSONSerializer)
