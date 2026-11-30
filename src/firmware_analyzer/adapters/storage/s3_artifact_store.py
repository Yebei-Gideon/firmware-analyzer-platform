from pathlib import Path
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

    def healthcheck(self) -> bool:
        self._internal_client.head_bucket(Bucket=self.bucket)
        return True

    def upload_file(self, local_path: Path, s3_key: str, content_type: str = "application/json") -> None:
        self._internal_client.upload_file(
            str(local_path),
            self.bucket,
            s3_key,
            ExtraArgs={"ContentType": content_type},
        )

    def delete_prefix(self, prefix: str) -> int:
        """Delete all S3 objects under the given key prefix and return the count removed."""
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
            )
        )
