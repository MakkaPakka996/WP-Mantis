#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Exercise the benign fixture in a disposable WordPress installation.

Requires a local WordPress image containing WP-CLI and a local MariaDB image.
Creates its own Docker network and containers, removed on completion.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

REF = Path(__file__).resolve().parent.parent
FIXTURE = REF / "tests" / "fixtures" / "wp-runtime-smoke"
HTTP_CLIENT = r"""
$request = json_decode(stream_get_contents(STDIN), true);
$headers = array('Content-Type: application/json');
if ($request['user'] !== '') {
    $headers[] = 'Authorization: Basic ' . base64_encode($request['user'] . ':' . $request['password']);
}
$options = array('http' => array(
    'method' => $request['payload'] === null ? 'GET' : 'POST',
    'header' => implode("\r\n", $headers),
    'ignore_errors' => true,
    'timeout' => 15,
));
if ($request['payload'] !== null) {
    $options['http']['content'] = $request['body'];
}
$body = @file_get_contents(
    'http://127.0.0.1:' . (int) $request['port'] . '/?rest_route=/wp-mantis-runtime/v1/' . $request['route'],
    false,
    stream_context_create($options)
);
if ($body === false) {
    fwrite(STDERR, 'Local HTTP request failed');
    exit(1);
}
preg_match('/\s(\d{3})\s/', $http_response_header[0], $status);
echo json_encode(array('status' => (int) $status[1], 'body' => json_decode($body, true)));
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wordpress-image", required=True)
    parser.add_argument("--database-image", default="mariadb:10.11")
    parser.add_argument("--http-port", type=int, default=80)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not 1 <= args.http_port <= 65535:
        parser.error("--http-port must be between 1 and 65535")
    out = args.output or REF / "static" / "runs" / datetime.now().strftime("wp-runtime-%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    prefix = "wp-runtime-" + secrets.token_hex(5)
    network, database, wordpress = prefix + "-net", prefix + "-db", prefix + "-wp"
    checks: list[dict] = []
    http_events: list[dict] = []
    passwords = [secrets.token_urlsafe(24) for _ in range(4)]
    report = {
        "scope": "benign WordPress plugin functional tests",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "wordpress_image": args.wordpress_image,
        "database_image": args.database_image,
        "http_port": args.http_port,
        "http_client": "PHP HTTP client through the container's Apache loopback endpoint",
        "checks": checks,
    }
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in FIXTURE.glob("*.php")}
    report["plugin_source_sha256"] = before
    report["test_script_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    report["resources"] = {"wordpress": wordpress, "database": database, "network": network}

    def redacted(text: str) -> str:
        for password in passwords:
            text = text.replace(password, "[REDACTED]")
        return text

    def command(argv: list[str], *, required: bool = True, timeout: int = 90,
                input_text: str | None = None) -> subprocess.CompletedProcess:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, input=input_text)
        if required and result.returncode:
            raise RuntimeError(redacted(result.stdout + result.stderr)[-4000:])
        return result

    def wp(*argv: str) -> str:
        return command(["docker", "exec", wordpress, "wp", "--allow-root", "--path=/var/www/html", *argv]).stdout.strip()

    def check(name: str, passed: bool, **details) -> None:
        checks.append({"name": name, "passed": bool(passed), **details})
        print(("PASS " if passed else "FAIL ") + name, flush=True)
        if not passed:
            raise AssertionError(name)

    def wait_for(argv: list[str], seconds: int = 90) -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if command(argv, required=False, timeout=10).returncode == 0:
                return
            time.sleep(1)
        raise TimeoutError("WordPress test environment did not become ready")

    try:
        with tempfile.TemporaryDirectory(prefix="wp-runtime-config-") as temp:
            temp_path = Path(temp)
            db_env, wp_env = temp_path / "database.env", temp_path / "wordpress.env"
            db_env.write_text(
                "MARIADB_DATABASE=wordpress\nMARIADB_USER=runtime_test\n"
                f"MARIADB_PASSWORD={passwords[0]}\nMARIADB_ROOT_PASSWORD={passwords[1]}\n"
            )
            wp_env.write_text(
                "WORDPRESS_DB_HOST=database:3306\nWORDPRESS_DB_NAME=wordpress\n"
                f"WORDPRESS_DB_USER=runtime_test\nWORDPRESS_DB_PASSWORD={passwords[0]}\n"
                "WORDPRESS_CONFIG_EXTRA=define('WP_ENVIRONMENT_TYPE', 'local');\n"
            )
            db_env.chmod(0o600)
            wp_env.chmod(0o600)
            command(["docker", "network", "create", "--internal", network])
            command(["docker", "run", "-d", "--pull=never", "--name", database,
                     "--network", network, "--network-alias", "database", "--env-file", str(db_env), args.database_image])
            wait_for(["docker", "exec", database, "healthcheck.sh", "--connect", "--innodb_initialized"])
            command(["docker", "run", "-d", "--pull=never", "--name", wordpress,
                     "--network", network, "--env-file", str(wp_env),
                     "--mount", f"type=bind,src={FIXTURE},dst=/var/www/html/wp-content/plugins/wp-runtime-smoke,readonly",
                     args.wordpress_image])
            wait_for(["docker", "exec", wordpress, "test", "-f", "/var/www/html/wp-config.php"])
            wait_for(["docker", "exec", wordpress, "php", "-r", f"exit(@fsockopen('127.0.0.1', {args.http_port}) ? 0 : 1);"])
            mounts = json.loads(command(["docker", "inspect", "--format", "{{json .Mounts}}", wordpress]).stdout)
            check("plugin source mount is read-only", any(
                item.get("Destination") == "/var/www/html/wp-content/plugins/wp-runtime-smoke" and item.get("RW") is False
                for item in mounts
            ))
            base = "http://localhost:" + str(args.http_port)
            wp("core", "install", "--url=" + base, "--title=Runtime Smoke", "--admin_user=runtime_admin",
               "--admin_password=" + passwords[2], "--admin_email=runtime@example.invalid", "--skip-email")
            report["wordpress_version"] = wp("core", "version")
            report["php_version"] = command(["docker", "exec", wordpress, "php", "-r", "echo PHP_VERSION;"]).stdout
            report["wordpress_image_id"] = command(["docker", "image", "inspect", "--format", "{{.Id}}", args.wordpress_image]).stdout.strip()
            report["database_image_id"] = command(["docker", "image", "inspect", "--format", "{{.Id}}", args.database_image]).stdout.strip()
            for name in before:
                command(["docker", "exec", wordpress, "php", "-l", "/var/www/html/wp-content/plugins/wp-runtime-smoke/" + name])
            check("PHP syntax", True)
            wp("plugin", "activate", "wp-runtime-smoke")
            check("activation creates default option", wp("option", "get", "wp_mantis_runtime_message") == "Runtime ready")
            wp("user", "create", "runtime_subscriber", "subscriber@example.invalid", "--role=subscriber",
               "--user_pass=" + passwords[3])
            admin_auth = wp("user", "application-password", "create", "runtime_admin", "runtime-smoke", "--porcelain")
            subscriber_auth = wp("user", "application-password", "create", "runtime_subscriber", "runtime-smoke", "--porcelain")
            passwords.extend([admin_auth, subscriber_auth])

            def request(route: str, *, user: str = "", password: str = "", payload: dict | None = None) -> tuple[int, dict]:
                body = json.dumps(payload, ensure_ascii=False) if payload is not None else None
                result = command(
                    ["docker", "exec", "-i", wordpress, "php", "-r", HTTP_CLIENT],
                    input_text=json.dumps({"route": route, "user": user, "password": password, "payload": payload,
                                           "body": body, "port": args.http_port}),
                )
                response = json.loads(result.stdout)
                # Deliberately omit passwords and Authorization headers.
                http_events.append({
                    "sequence": len(http_events) + 1,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "method": "GET" if payload is None else "POST",
                    "route": route, "principal": user or "guest", "payload": payload,
                    "request_body_sha256": hashlib.sha256(body.encode()).hexdigest() if body is not None else None,
                    "status": response["status"], "response": response["body"],
                })
                with (out / "http-events.jsonl").open("a", encoding="utf-8") as stream:
                    stream.write(redacted(json.dumps(http_events[-1], ensure_ascii=False)) + "\n")
                return response["status"], response["body"]

            status, body = request("health")
            check("public health endpoint", status == 200 and body == {"status": "ok", "plugin_version": "0.0.1"}, status=status)
            for user, password in (("runtime_subscriber", subscriber_auth), ("runtime_admin", admin_auth)):
                status, body = request("health", user=user, password=password)
                check(user + " health endpoint", status == 200 and body.get("status") == "ok", status=status)
            for payload, label in ((None, "read"), ({"message": "Guest change"}, "write")):
                status, _ = request("settings", payload=payload)
                check("guest settings " + label + " denied", status in (401, 403), status=status)
                status, _ = request("settings", user="runtime_subscriber", password=subscriber_auth, payload=payload)
                check("subscriber settings " + label + " denied", status == 403, status=status)
            check("denied writes leave option unchanged", wp("option", "get", "wp_mantis_runtime_message") == "Runtime ready")
            status, body = request("settings", user="runtime_admin", password=admin_auth)
            check("administrator reads settings", status == 200 and body.get("message") == "Runtime ready", status=status)
            for value, label in (("m" * 120, "120-character boundary"), ("0", "zero string"), ("中文消息 🌿", "Unicode message")):
                status, body = request("settings", user="runtime_admin", password=admin_auth, payload={"message": value})
                check(label + " accepted", status == 200 and body.get("message") == value, status=status)
                status, body = request("settings", user="runtime_admin", password=admin_auth)
                check(label + " persisted", status == 200 and body.get("message") == value, status=status)
            status, body = request("settings", user="runtime_admin", password=admin_auth, payload={"message": "  Runtime\n message  "})
            check("administrator saves sanitized message", status == 200 and body.get("message") == "Runtime message", status=status)
            for payload, label in (({}, "missing message"), ({"message": ""}, "empty message"),
                                   ({"message": "x" * 121}, "long message"), ({"message": 123}, "non-string message"),
                                   ({"message": None}, "null message"), ({"message": " \n\t "}, "whitespace message"),
                                   ({"message": []}, "array message"), ({"message": {}}, "object message")):
                status, _ = request("settings", user="runtime_admin", password=admin_auth, payload=payload)
                check(label + " rejected", status == 400, status=status)
            check("invalid inputs leave stored message unchanged", wp("option", "get", "wp_mantis_runtime_message") == "Runtime message")
            check("shortcode renders stored message", wp("eval", "echo do_shortcode('[wp_mantis_runtime_status]');") == '<span class="wp-mantis-runtime-status">Runtime message</span>')
            status, body = request("settings", user="runtime_admin", password=admin_auth, payload={"message": "Runtime & message"})
            check("administrator saves ordinary punctuation", status == 200 and body.get("message") == "Runtime & message", status=status)
            check("shortcode escapes ampersand", wp("eval", "echo do_shortcode('[wp_mantis_runtime_status]');") == '<span class="wp-mantis-runtime-status">Runtime &amp; message</span>')
            wp("plugin", "deactivate", "wp-runtime-smoke")
            check("deactivation preserves settings", wp("option", "get", "wp_mantis_runtime_message") == "Runtime & message")
            status, _ = request("health")
            check("deactivation removes health route", status == 404, status=status)
            status, _ = request("settings", user="runtime_admin", password=admin_auth)
            check("deactivation removes settings route", status == 404, status=status)
            wp("plugin", "activate", "wp-runtime-smoke")
            check("reactivation preserves settings", wp("option", "get", "wp_mantis_runtime_message") == "Runtime & message")
            status, body = request("health")
            check("reactivation restores route", status == 200 and body.get("status") == "ok", status=status)
            check("reactivation restores shortcode", wp("eval", "echo do_shortcode('[wp_mantis_runtime_status]');") == '<span class="wp-mantis-runtime-status">Runtime &amp; message</span>')
            wp("plugin", "deactivate", "wp-runtime-smoke")
            wp("eval", "require_once ABSPATH . 'wp-admin/includes/plugin.php'; uninstall_plugin('wp-runtime-smoke/wp-runtime-smoke.php');")
            check("uninstall removes option", wp("eval", "echo get_option('wp_mantis_runtime_message', '__missing__');") == "__missing__")
            wp("plugin", "activate", "wp-runtime-smoke")
            check("activation after uninstall recreates default", wp("option", "get", "wp_mantis_runtime_message") == "Runtime ready")
            status, body = request("settings", user="runtime_admin", password=admin_auth)
            check("reinstalled settings return default", status == 200 and body.get("message") == "Runtime ready", status=status)
            wp("plugin", "deactivate", "wp-runtime-smoke")
            wp("eval", "require_once ABSPATH . 'wp-admin/includes/plugin.php'; uninstall_plugin('wp-runtime-smoke/wp-runtime-smoke.php');")
            check("final uninstall removes option", wp("eval", "echo get_option('wp_mantis_runtime_message', '__missing__');") == "__missing__")
            report["status"] = "passed"
    except Exception as exc:
        report["status"] = "failed"
        report["error"] = redacted(str(exc))
        print("FAIL " + report["error"], flush=True)
        for name in (wordpress, database):
            result = command(["docker", "logs", "--tail", "60", name], required=False)
            (out / (name + ".log")).write_text(redacted(result.stdout + result.stderr))
    finally:
        for name in (wordpress, database):
            command(["docker", "rm", "--force", "--volumes", name], required=False)
        command(["docker", "network", "rm", network], required=False)
        after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in FIXTURE.glob("*.php")}
        checks.append({"name": "fixture source unchanged", "passed": before == after})
        removed = all(command(["docker", "container", "inspect", name], required=False).returncode != 0 for name in (wordpress, database))
        removed = removed and command(["docker", "network", "inspect", network], required=False).returncode != 0
        checks.append({"name": "temporary containers and network removed", "passed": removed})
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        report["http_event_count"] = len(http_events)
        report["http_evidence_file"] = "http-events.jsonl" if http_events else None
        report["status"] = "passed" if report.get("status") == "passed" and all(c["passed"] for c in checks) else "failed"
        (out / "functional-results.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))
        print("Results " + str(out / "functional-results.json"), flush=True)
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
