from sqlalchemy import select

from app.auth import hash_password
from app.config import get_settings
from app.database import SessionLocal
from app.models import SecurityPolicy, User, UserRole


def bootstrap_admin() -> User | None:
    settings = get_settings()
    if not settings.bouncer_admin_email or not settings.bouncer_admin_password:
        return None
    db = SessionLocal()
    try:
        user = db.scalar(select(User).where(User.email == settings.bouncer_admin_email.lower()))
        if user:
            if user.role != UserRole.admin:
                user.role = UserRole.admin
                db.commit()
            return user
        user = User(
            email=settings.bouncer_admin_email.lower(),
            full_name="Bouncer Administrator",
            password_hash=hash_password(settings.bouncer_admin_password),
            role=UserRole.admin,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user
    finally:
        db.close()


def bootstrap_policies() -> None:
    db = SessionLocal()
    try:
        defaults = [
            ("Sensitive database updates require approval", "database", "update_record",
             "REQUIRE_HUMAN_APPROVAL", "sensitive", '["regular","admin"]',
             "Database modifications require an authorized human decision"),
        ]
        for name, server, tool, effect, sensitivity, roles, description in defaults:
            existing = db.scalar(select(SecurityPolicy).where(SecurityPolicy.name == name))
            if existing is None:
                db.add(SecurityPolicy(
                    name=name, server=server, tool=tool, effect=effect,
                    sensitivity=sensitivity, allowed_roles=roles, description=description,
                ))
        db.commit()
    finally:
        db.close()
