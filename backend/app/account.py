"""Create an account, or give an existing one a new password.

Run:  python -m app.account you@example.com --name "Your Name" --role admin
It asks for the password and stores only its hash.
"""
from __future__ import annotations
import argparse
import getpass
import sys

from .auth import hash_password
from .database import SessionLocal, init_db
from .models import Role, User


def save(email: str, password: str, name: str = "", role: str = "viewer") -> str:
    if len(password) < 8:
        raise ValueError("The password needs eight characters or more.")
    init_db()
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        if user:
            user.hashed_password = hash_password(password)
            done = f"{email} has a new password."
        else:
            db.add(User(email=email, full_name=name or email, role=Role(role), hashed_password=hash_password(password)))
            done = f"{email} was added as {role}."
        db.commit()
        return done
    finally:
        db.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Create a Marsad account, or give an existing one a new password.")
    p.add_argument("email")
    p.add_argument("--name", default="")
    p.add_argument("--role", choices=[r.value for r in Role], default="viewer")
    a = p.parse_args()
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("The same again: "):
        sys.exit("The two were not the same, so nothing was changed.")
    try:
        print(save(a.email, first, a.name, a.role))
    except ValueError as e:
        sys.exit(str(e))
