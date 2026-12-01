"""Explicit demo-only maintenance operations for the portfolio deployment."""
import argparse
import asyncio
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select

from config import get_settings
from models import AuditLog, engine


async def prune_audit(apply: bool) -> int:
    settings = get_settings()
    if settings.app_env.lower() != "demo":
        raise SystemExit("Audit pruning is demo-only; refusing to delete non-demo audit history.")
    cutoff = datetime.now(timezone.utc) - timedelta(days=settings.audit_retention_days)
    async with engine.begin() as connection:
        count = await connection.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.created_at < cutoff)
        )
        count = int(count or 0)
        if apply:
            await connection.execute(delete(AuditLog).where(AuditLog.created_at < cutoff))
    print(f"{'Deleted' if apply else 'Would delete'} {count} audit events older than {settings.audit_retention_days} days.")
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["prune-audit"])
    parser.add_argument("--apply", action="store_true", help="perform the deletion; without it, only report count")
    args = parser.parse_args()
    asyncio.run(prune_audit(args.apply))


if __name__ == "__main__":
    main()
