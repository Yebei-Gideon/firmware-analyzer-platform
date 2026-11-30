from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    fa_env: str = "production"
    fa_workdir: str = "/work"
    fa_runs_dir: str = "/work/runs"
    redis_url: str = "redis://redis:6379/0"
    fa_queue_name: str = "firmware-analyzer"

    s3_endpoint_url: str = "http://rustfs:9000"
    s3_public_endpoint_url: str = "http://localhost:9000"
    s3_region: str = "us-east-1"
    s3_bucket: str = "firmware-analyzer"
    s3_force_path_style: bool = True
    aws_access_key_id: str = "rustfsadmin"
    aws_secret_access_key: str = "rustfsadmin123"
    fa_presign_expires_seconds: int = 3600


@lru_cache
def get_settings() -> Settings:
    return Settings()
