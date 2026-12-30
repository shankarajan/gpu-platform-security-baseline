import copy
import json
import subprocess
import sys

import pytest

from gpu_baseline.check import check

DIGEST = "app@sha256:" + "0" * 64
LABEL = "nvidia.com/gpu.sharing-strategy"


def node(name="n1", tainted=True, sharing=None):
    return {"kind": "Node", "metadata": {"name": name, "labels": {LABEL: sharing} if sharing else {}},
            "spec": {"taints": [{"effect": "NoSchedule"}]} if tainted else {},
            "status": {"capacity": {"nvidia.com/gpu": "8"}}}


def pod(space="a", spec=None, container=None, phase="Running"):
    base = {"name": "c", "image": DIGEST, "securityContext": {"runAsNonRoot": True},
            "resources": {"limits": {"nvidia.com/gpu": "1"}}}
    return {"kind": "Pod", "metadata": {"name": "p", "namespace": space}, "status": {"phase": phase},
            "spec": {"nodeName": "n1", "containers": [{**base, **(container or {})}], **(spec or {})}}


def run(*items, **options):
    return [text for _, _, text in check({"items": copy.deepcopy(list(items))}, **options)[0]]


def test_clean():
    assert run(node(), pod()) == []


@pytest.mark.parametrize("spec,container,expected", [
    ({"hostPID": True}, None, "hostPID"),
    ({"hostNetwork": True}, None, "hostNetwork"),
    ({"volumes": [{"hostPath": {"path": "/dev"}}]}, None, "host path /dev"),
    (None, {"securityContext": {"privileged": True, "runAsNonRoot": True}}, "privileged"),
    (None, {"securityContext": {}}, "may run as root"),
    (None, {"image": "app:latest"}, "not pinned"),
    (None, {"resources": {}, "env": [{"name": "NVIDIA_VISIBLE_DEVICES", "value": "all"}]}, "outside the scheduler"),
])
def test_pod_findings(spec, container, expected):
    found = run(node(), pod(spec=spec, container=container))
    assert len(found) == 1 and expected in found[0]


def test_init_containers_are_checked():
    init = {"name": "i", "image": DIGEST, "securityContext": {"privileged": True, "runAsNonRoot": True}}
    assert "privileged" in run(node(), pod(spec={"initContainers": [init]}))[0]


def test_sharing_between_tenants():
    assert any("Use MIG" in f for f in run(node(sharing="time-slicing"), pod("a"), pod("b")))
    assert run(node(sharing="time-slicing"), pod("a"), pod("a")) == []
    assert run(node(), pod("a"), pod("b")) == []


def test_untainted_node():
    assert "no taint" in run(node(tainted=False))[0]


def test_skips_trusted_finished_and_non_gpu():
    bad = {"hostPID": True}
    assert run(node(), pod("gpu-operator", bad), trusted=["gpu-operator"]) == []
    assert run(node(), pod(spec=bad, phase="Succeeded")) == []
    assert run(node(), pod(spec={**bad, "nodeName": "cpu"}, container={"resources": {}})) == []


@pytest.mark.parametrize("name,version,count", [
    ("toolkit", "1.17.7", 1), ("toolkit", "1.17.8", 0), ("toolkit", "v1.18.0-1", 0),
    ("operator", "v25.3.0", 1), ("operator", "25.3.1", 0),
])
def test_versions(name, version, count):
    assert len(run(node(), versions={name: version})) == count


def test_command_line(tmp_path):
    def cli(*args):
        return subprocess.run([sys.executable, "-m", "gpu_baseline", *args], capture_output=True, text=True)
    assert cli("examples/cluster.json", "--toolkit", "1.17.7").returncode == 1
    file = tmp_path / "c.json"
    file.write_text(json.dumps({"items": [node(), pod()]}))
    assert cli(str(file)).returncode == 0
    file.write_text(json.dumps({"items": []}))
    assert cli(str(file)).returncode == 2
