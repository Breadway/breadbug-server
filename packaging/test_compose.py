import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

COMPOSE = Path(__file__).resolve().with_name("docker-compose.yml")


class ComposeConfigTest(unittest.TestCase):
    def _render(self):
        docker = shutil.which("docker")
        if docker is None:
            self.skipTest("docker CLI not available")
        probe = subprocess.run(
            [docker, "compose", "version"],
            text=True,
            capture_output=True,
        )
        if probe.returncode != 0:
            self.skipTest("docker compose plugin not available")
        env = os.environ.copy()
        for key in list(env):
            if key.startswith("BREADBUG_"):
                env.pop(key)
        with tempfile.TemporaryDirectory() as tmp:
            empty_env = Path(tmp) / "empty.env"
            empty_env.write_text("")
            proc = subprocess.run(
                [
                    docker,
                    "compose",
                    "--env-file",
                    str(empty_env),
                    "-f",
                    str(COMPOSE),
                    "config",
                    "--format",
                    "json",
                ],
                cwd=COMPOSE.parent.parent,
                env=env,
                text=True,
                capture_output=True,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_embed_host_pins_packaging_bridge_gateway(self):
        rendered = self._render()
        network = rendered["networks"]["breadbug"]
        self.assertEqual(network["name"], "packaging_breadbug")
        configs = network["ipam"]["config"]
        self.assertEqual(len(configs), 1)
        self.assertEqual(configs[0]["subnet"], "172.24.0.0/16")
        gateway = configs[0]["gateway"]
        self.assertEqual(gateway, "172.24.0.1")

        service = rendered["services"]["breadbug-server"]
        self.assertEqual(service["extra_hosts"], [f"host.docker.internal={gateway}"])
        self.assertNotIn("host-gateway", " ".join(service["extra_hosts"]))
        self.assertEqual(
            service["environment"]["BREADBUG_EMBED_URL"],
            "http://host.docker.internal:7311/embed",
        )


if __name__ == "__main__":
    unittest.main()
