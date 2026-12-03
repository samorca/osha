import concurrent.futures
import os
from pathlib import Path
import subprocess
import threading
import time
import urllib.request
from uuid import uuid4

import pytest


pytestmark = pytest.mark.skipif(
    os.environ.get("OSHA_DOCKER_ROLLOUT_TESTS") != "1",
    reason="Opt-in test creates isolated Docker containers and a network.",
)


def test_gateway_switch_and_rollback_preserve_requests(tmp_path):
    root = Path(__file__).resolve().parents[2]
    image = "nginx:1.28-alpine"
    network = f"osha-rollout-test-{uuid4().hex[:12]}"
    containers = []

    def docker(*arguments):
        return subprocess.check_output(
            ["docker", *arguments], text=True, stderr=subprocess.STDOUT
        ).strip()

    def wait_for(url, expected):
        deadline = time.monotonic() + 15
        last_error = None
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(url, timeout=2) as response:
                    if response.read().decode() == expected:
                        return
            except OSError as exc:
                last_error = exc
            time.sleep(0.05)
        pytest.fail(f"{url} did not become {expected}: {last_error}")

    docker("network", "create", network)
    try:
        body = b"z" * 131072
        slow_file = tmp_path / "slow.bin"
        slow_file.write_bytes(body)
        for color in ("blue", "green"):
            config = tmp_path / f"{color}.conf"
            config.write_text(
                "events {} http { server { listen 8088; listen 5723; "
                f"location / {{ return 200 '{color}'; }} "
                "location = /slow { alias /site/slow.bin; limit_rate 32k; } "
                "} }\n"
            )
            containers.append(docker(
                "run", "--detach", "--pull=never", "--network", network,
                "--network-alias", color,
                "--mount", f"type=bind,src={config},dst=/etc/nginx/nginx.conf,readonly",
                "--mount", f"type=bind,src={slow_file},dst=/site/slow.bin,readonly",
                image, "nginx", "-g", "daemon off;",
            ))
        state = tmp_path / "state"
        state.mkdir()
        gateway = docker(
            "run", "--detach", "--pull=never", "--network", network,
            "-p", "127.0.0.1::8088", "-p", "127.0.0.1::5723",
            "-e", "BLUE_API=blue:8088", "-e", "BLUE_CONSOLE=blue:5723",
            "-e", "GREEN_API=green:8088", "-e", "GREEN_CONSOLE=green:5723",
            "--mount", f"type=bind,src={root / 'infra/docker/rollout'},dst=/opt/osha/rollout,readonly",
            "--mount", f"type=bind,src={state},dst=/state",
            "--entrypoint", "/bin/sh", image, "/opt/osha/rollout/gateway.sh", "start",
        )
        containers.append(gateway)
        def gateway_urls():
            api_port = docker("port", gateway, "8088/tcp").rsplit(":", 1)[1]
            console_port = docker("port", gateway, "5723/tcp").rsplit(":", 1)[1]
            return [
                f"http://127.0.0.1:{api_port}/health/ready",
                f"http://127.0.0.1:{console_port}/",
            ]

        urls = gateway_urls()
        for url in urls:
            wait_for(url, "blue")
        stop = threading.Event()
        slow_started = threading.Event()
        results = []

        def long_request():
            with urllib.request.urlopen(urls[0].replace("/health/ready", "/slow"), timeout=10) as response:
                slow_started.set()
                return response.read()

        def traffic():
            while not stop.is_set():
                for url in urls:
                    with urllib.request.urlopen(url, timeout=3) as response:
                        assert response.status == 200
                        results.append(response.read().decode())
                time.sleep(0.005)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            requests = executor.submit(traffic)
            inflight = executor.submit(long_request)
            try:
                assert slow_started.wait(timeout=5)
                time.sleep(0.25)
                for color in ("green", "blue"):
                    docker("exec", gateway, "sh", "/opt/osha/rollout/gateway.sh", color)
                    for url in urls:
                        wait_for(url, color)
                    time.sleep(0.5)
                docker("exec", gateway, "sh", "/opt/osha/rollout/gateway.sh", "green")
                for url in urls:
                    wait_for(url, "green")
            finally:
                stop.set()
                requests.result(timeout=10)
            assert inflight.result(timeout=10) == body
        assert len(results) >= 100
        assert set(results) == {"blue", "green"}
        docker("restart", gateway)
        for url in gateway_urls():
            wait_for(url, "green")
        docker("stop", containers[0])
        rejected = subprocess.run(
            ["docker", "exec", gateway, "sh", "/opt/osha/rollout/gateway.sh", "blue"],
            text=True, capture_output=True,
        )
        assert rejected.returncode != 0
        assert "not ready" in rejected.stderr
        for url in gateway_urls():
            wait_for(url, "green")
        print(f"{len(results)} successful requests across traffic switches and rollback.")
    finally:
        for container in reversed(containers):
            docker("rm", "--force", container)
        docker("network", "rm", network)
