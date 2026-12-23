"""Weak spots in an AWS account's IAM, read through the `aws` command line tool the operator has installed.

    cloud_iam.py aws PROFILE

Reads only, but asks AWS to generate its credential report. The SecurityAudit managed policy is enough. Keep the profile
name in tools.toml: which account is looked at is the operator's choice, not a model's."""

import base64
import csv
import io
import json
import subprocess
import sys
import time
from datetime import datetime, timezone

ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
OLD_KEY_DAYS, UNUSED_DAYS = 90, 90


def aws(profile: str, *cmd: str) -> dict:
    prof = [] if profile == "default" else ["--profile", profile]
    r = subprocess.run(["aws", *prof, *cmd, "--output", "json"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    if r.returncode:
        raise RuntimeError(" ".join(r.stderr.split())[:300] or f"aws {cmd[1]} failed")
    return json.loads(r.stdout or "{}")


def row(head: str, **fields) -> str:
    text = [head] + [f'{k}="' + " ".join(str(v).split()).replace('"', "'")[:300] + '"' for k, v in fields.items() if v not in (None, "")]
    return " ".join(text)


def days(when: str) -> int | None:
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(when.replace("Z", "+00:00"))).days
    except ValueError:  # N/A, no_information, not_supported
        return None


def report(profile: str) -> list[dict]:
    for _ in range(20):
        if aws(profile, "iam", "generate-credential-report").get("State") == "COMPLETE":
            break
        time.sleep(2)
    content = aws(profile, "iam", "get-credential-report")["Content"]
    return list(csv.DictReader(io.StringIO(base64.b64decode(content).decode("utf-8"))))


def users(profile: str):
    for u in report(profile):
        name, why = u["user"], []
        root = name == "<root_account>"
        mfa = u["mfa_active"] == "true"
        if root and not mfa:
            why.append("the root user has no second factor")
        if not root and u["password_enabled"] == "true" and not mfa:
            why.append("it can log in to the console with a password alone")
        used = days(u["password_last_used"])
        if root and used is not None and used <= 30:
            why.append(f"the root user logged in {used} days ago; everyday work should not need it")
        if not root and u["password_enabled"] == "true" and used is not None and used > UNUSED_DAYS:
            why.append(f"its password has not been used for {used} days")
        for n in ("1", "2"):
            if u[f"access_key_{n}_active"] != "true":
                continue
            if root:
                why.append("the root user has an access key")
            age, last = days(u[f"access_key_{n}_last_rotated"]), days(u[f"access_key_{n}_last_used_date"])
            if age is not None and age > OLD_KEY_DAYS:
                why.append(f"access key {n} is {age} days old")
            if last is None:
                why.append(f"access key {n} is active and was never used")
            elif last > UNUSED_DAYS:
                why.append(f"access key {n} is active and has not been used for {last} days")
        yield row("aws account", User=name, Created=u["user_creation_time"], Console=u["password_enabled"], MFA=u["mfa_active"],
                  LastConsoleLogin=u["password_last_used"])
        for w in why:
            yield row("aws FINDING", User=name, Why=w)


def admins(profile: str):
    who = aws(profile, "iam", "list-entities-for-policy", "--policy-arn", ADMIN)
    for kind, key in (("user", "User"), ("group", "Group"), ("role", "Role")):
        for e in who.get(f"Policy{key}s", []):
            name = e[f"{key}Name"]
            yield row("aws administrator", Kind=kind, Name=name)
            if kind == "role":
                trust = aws(profile, "iam", "get-role", "--role-name", name)["Role"].get("AssumeRolePolicyDocument", {})
                statements = trust.get("Statement", [])
                for s in statements if isinstance(statements, list) else [statements]:
                    p = s.get("Principal")
                    given = p.get("AWS", []) if isinstance(p, dict) else p
                    if s.get("Effect") == "Allow" and "*" in (given if isinstance(given, list) else [given]):
                        yield row("aws FINDING", Role=name, Why="any AWS account may become this administrator role"
                                  + (", if a condition is met" if s.get("Condition") else ""))


def policy(profile: str):
    try:
        p = aws(profile, "iam", "get-account-password-policy")["PasswordPolicy"]
    except RuntimeError as exc:
        if "NoSuchEntity" not in str(exc):
            raise
        yield row("aws FINDING", Why="the account has no password policy, so AWS's minimum of 8 characters applies")
        return
    yield row("aws password-policy", MinimumLength=p.get("MinimumPasswordLength"), ReusePrevented=p.get("PasswordReusePrevention"))
    if p.get("MinimumPasswordLength", 0) < 14:
        yield row("aws FINDING", Why=f"passwords may be as short as {p.get('MinimumPasswordLength')} characters")


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "aws":
        print("usage: cloud_iam.py aws PROFILE", file=sys.stderr)
        return 2
    try:
        me = aws(argv[1], "sts", "get-caller-identity")
    except FileNotFoundError:
        print("source AWS: MISSING, the aws command line tool is not installed")
        return 1
    except (RuntimeError, subprocess.TimeoutExpired, ValueError) as exc:
        print(f"source AWS: COULD NOT READ: {exc}")
        return 1
    print(row("aws identity", Account=me.get("Account"), As=me.get("Arn")))
    blind = 0
    for what, rows in (("users", users), ("administrators", admins), ("password policy", policy)):
        try:
            got = list(rows(argv[1]))
            print("\n".join(got) or f"{what}: none found")
        except (RuntimeError, subprocess.TimeoutExpired, ValueError, KeyError) as exc:
            blind += 1
            print(f"{what}: COULD NOT READ: {exc}")
    print("note: only the AdministratorAccess policy counts as administrator here; a custom policy can grant as much")
    return 1 if blind == 3 else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
