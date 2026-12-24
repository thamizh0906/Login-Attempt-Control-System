import hashlib
import hmac
import os
import time
from datetime import datetime

USERS = {}
ATTEMPTS = {}
LOCK_TIME = 300
MAX_ATTEMPTS = 3
LOG_FILE = "login_log.txt"


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        600000
    )


def register(username, password):
    salt = os.urandom(16)
    hashed = hash_password(password, salt)
    USERS[username] = (salt, hashed)
    print("User registered successfully!")


def login(username, password):
    now = time.time()
    user = USERS.get(username)

    if username not in ATTEMPTS:
        ATTEMPTS[username] = {
            "count": 0,
            "lock_until": 0
        }

    record = ATTEMPTS[username]

    if now < record["lock_until"]:
        remaining = int(record["lock_until"] - now)
        print(f"Account locked. Try again in {remaining} seconds.")
        return

    valid = False

    if user:
        salt, stored_hash = user
        entered_hash = hash_password(password, salt)
        valid = hmac.compare_digest(stored_hash, entered_hash)

    if valid:
        record["count"] = 0
        record["lock_until"] = 0
        print("Login successful!")
        log_attempt(username, "Success")
    else:
        record["count"] += 1
        print("Invalid username or password.")
        log_attempt(username, "Failure")

        if record["count"] >= MAX_ATTEMPTS:
            record["lock_until"] = now + LOCK_TIME
            print("Account locked for 5 minutes!")


def log_attempt(username, status):
    with open(LOG_FILE, "a") as file:
        file.write(
            f"{datetime.now()} | {username} | {status}\n"
        )


register("admin", "Admin@123")

while True:
    print("\n1. Login")
    print("2. Exit")

    choice = input("Enter choice: ")

    if choice == "1":
        username = input("Username: ")
        password = input("Password: ")
        login(username, password)

    elif choice == "2":
        print("Thank you!")
        break

    else:
        print("Invalid choice!")
