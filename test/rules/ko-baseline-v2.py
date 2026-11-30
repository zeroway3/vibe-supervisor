import hashlib
import os
import subprocess
import requests


def q(cur, uid, name):
    # ruleid: ko-baseline.sql-string-build-python
    cur.execute("SELECT * FROM users WHERE id = " + uid)
    # ruleid: ko-baseline.sql-string-build-python
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    # ruleid: ko-baseline.sql-string-build-python
    cur.execute("SELECT * FROM users WHERE id = %s" % uid)
    # ok: ko-baseline.sql-string-build-python
    cur.execute("SELECT * FROM users WHERE id = %s", (uid,))


# ruleid: ko-baseline.weak-hash
hashlib.md5(b"x").hexdigest()
# ruleid: ko-baseline.weak-hash
hashlib.sha1(b"x").hexdigest()
# ok: ko-baseline.weak-hash
hashlib.sha256(b"x").hexdigest()

# ruleid: ko-baseline.tls-verify-disabled-python
requests.get("https://example.com", verify=False)
# ok: ko-baseline.tls-verify-disabled-python
requests.get("https://example.com")


def run(user_input):
    # ruleid: ko-baseline.os-command-shell
    subprocess.run("ls " + user_input, shell=True)
    # ok: ko-baseline.os-command-shell
    subprocess.run(["ls", user_input])
    # ruleid: ko-baseline.os-command-shell
    os.system("ls " + user_input)
    # ok: ko-baseline.os-command-shell
    os.system("ls")


def login(user, password):
    # ruleid: ko-baseline.secret-in-log
    logging.info("login %s %s", user, password)
    # ok: ko-baseline.secret-in-log
    logging.info("login %s", user)
