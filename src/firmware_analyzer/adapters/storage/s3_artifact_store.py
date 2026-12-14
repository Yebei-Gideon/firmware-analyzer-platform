import json
from pathlib import Path
from typing import Any

import boto3
from botocore.client import BaseClient
from botocore.config import Config
from firmware_analyzer.common.config import Settings


class S3ArtifactStore:
    def __init__(self, settings: Settings) -> None:
        self.bucket = settings.s3_bucket
        self.expires = settings.fa_presign_expires_seconds
        boto_cfg = Config(
            signature_version="s3v4",
            s3={"addressing_style": "path" if settings.s3_force_path_style else "auto"},
        )
        self._internal_client: BaseClient = boto3.client(
            "s3",
            endpoint_url=settings.s3_endpoint_url,
            aws_access_key_id=settings.aws_access_key_id,
            aws_secret_access_key=settings.aws_secret_access_key,
            region_name=settings.s3_region,
            config=boto_cfg,
        )
        self._public_client: BaseClient = boto3.client(
            "s3",
            endpoint_url=settings.s3_public_endpoint_url,
            aws_access_key_id=settings.aws_access_key_id,
            aws_secret_access_key=settings.aws_secret_access_key,
            region_name=settings.s3_region,
            config=boto_cfg,
        )

    @property
    def client(self) -> BaseClient:
        return self._internal_client

    def healthcheck(self) -> bool:
        self._internal_client.head_bucket(Bucket=self.bucket)
        return True

    def ensure_bucket(self) -> None:
        try:
            self._internal_client.head_bucket(Bucket=self.bucket)
        except Exception:
            self._internal_client.create_bucket(Bucket=self.bucket)

    def upload_file(
        self,
        local_path: Path,
        s3_key: str,
        content_type: str = "application/json",
    ) -> None:
        self._internal_client.upload_file(
            str(local_path),
            self.bucket,
            s3_key,
            ExtraArgs={"ContentType": content_type},
        )

    def download_file(self, s3_key: str, dest_path: Path) -> None:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        self._internal_client.download_file(self.bucket, s3_key, str(dest_path))

    def put_json(self, s3_key: str, payload: dict[str, Any]) -> None:
        self._internal_client.put_object(
            Bucket=self.bucket,
            Key=s3_key,
            Body=json.dumps(payload, indent=2).encode("utf-8"),
            ContentType="application/json",
        )

    def get_json(self, s3_key: str) -> dict[str, Any] | None:
        try:
            obj = self._internal_client.get_object(Bucket=self.bucket, Key=s3_key)
            return json.loads(obj["Body"].read().decode("utf-8", errors="replace"))
        except Exception:
            return None

    def get_text(self, s3_key: str) -> str | None:
        try:
            obj = self._internal_client.get_object(Bucket=self.bucket, Key=s3_key)
            return obj["Body"].read().decode("utf-8", errors="replace")
        except Exception:
            return None

    def list_run_ids(self, limit: int = 50) -> list[str]:
        """List recent run IDs stored under runs/<run_id>/ in S3, newest first."""
        entries: list[tuple[Any, str]] = []
        paginator = self._internal_client.get_paginator("list_objects_v2")
        for page in paginator.paginate(
                Bucket=self.bucket,
                Prefix="runs/",
                Delimiter="/",
        ):
            for cp in page.get("CommonPrefixes", []):
                prefix = cp.get("Prefix", "")
                parts = prefix.strip("/").split("/")
                if len(parts) == 2 and parts[1]:
                    run_id = parts[1]
                    meta_head = None
                    try:
                        meta_head = self._internal_client.head_object(
                            Bucket=self.bucket, Key=f"runs/{run_id}/run.json",
                        ).get("LastModified")
                    except Exception:
                        pass
                    entries.append((meta_head or 0, run_id))
        entries.sort(key=lambda item: str(item[0]), reverse=True)
        return [run_id for _, run_id in entries[:limit]]

    def delete_prefix(self, prefix: str) -> int:
        """Delete all S3 objects under the given key prefix and return the count
        removed."""
        deleted_count = 0
        paginator = self._internal_client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=self.bucket, Prefix=prefix):
            contents = page.get("Contents", [])
            if not contents:
                continue
            objects = [{"Key": obj["Key"]} for obj in contents]
            self._internal_client.delete_objects(
                Bucket=self.bucket,
                Delete={"Objects": objects, "Quiet": True},
            )
            deleted_count += len(objects)
        return deleted_count

    def presign_get(self, s3_key: str) -> str:
        return str(
            self._public_client.generate_presigned_url(
                "get_object",
                Params={"Bucket": self.bucket, "Key": s3_key},
                ExpiresIn=self.expires,
            ),
        )
