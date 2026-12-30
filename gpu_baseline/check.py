"""Check GPU workloads and nodes in a Kubernetes export for weak isolation."""

# Oldest versions that fix CVE-2025-23266 and CVE-2025-23267 (NVIDIA bulletin, July 2025).
# This is a floor, not a recommendation. Always compare with the latest bulletin.
MINIMUM = {"toolkit": (1, 17, 8), "operator": (25, 3, 1)}


def is_gpu(resource):
    return resource == "nvidia.com/gpu" or resource.startswith("nvidia.com/mig-")


def old_versions(versions):
    findings = []
    for name, text in versions.items():
        if not text:
            continue
        version = tuple(int(part) for part in text.lstrip("v").split("-")[0].split("."))
        if version < MINIMUM[name]:
            need = ".".join(map(str, MINIMUM[name]))
            findings.append(("high", f"{name} {text}", f"older than {need}, which fixed a container escape"))
    return findings


def check(export, trusted=(), versions=None):
    """Take `kubectl get nodes,pods -A -o json`. Return (findings, counts)."""
    items = export["items"]
    nodes = {n["metadata"]["name"]: n for n in items if n["kind"] == "Node"}
    pods = [p for p in items if p["kind"] == "Pod"]
    findings, tenants, gpu_pods = old_versions(versions or {}), {}, 0

    gpu_nodes = {name for name, node in nodes.items()
                 if any(is_gpu(r) for r in node.get("status", {}).get("capacity", {}))}
    for name in sorted(gpu_nodes):
        if not any(t.get("effect") in ("NoSchedule", "NoExecute") for t in nodes[name].get("spec", {}).get("taints", [])):
            findings.append(("medium", name, "no taint, so ordinary workloads can land on this GPU node"))

    for pod in pods:
        space, spec = pod["metadata"]["namespace"], pod["spec"]
        if space in trusted or pod.get("status", {}).get("phase") in ("Succeeded", "Failed"):
            continue
        name, on_gpu_node = f"{space}/{pod['metadata']['name']}", spec.get("nodeName") in gpu_nodes
        containers = spec.get("containers", []) + spec.get("initContainers", [])
        requests = any(is_gpu(r) for c in containers for r in c.get("resources", {}).get("limits", {}))
        if not (on_gpu_node or requests):
            continue
        add = lambda severity, text: findings.append((severity, name, text))
        if requests:
            gpu_pods += 1
            if on_gpu_node:
                tenants.setdefault(spec["nodeName"], set()).add(space)
        for field in ("hostPID", "hostIPC", "hostNetwork"):
            if spec.get(field):
                add("high", f"{field} is on")
        for volume in spec.get("volumes", []):
            if "hostPath" in volume:
                add("high", f"mounts host path {volume['hostPath'].get('path')}")
        for container in containers:
            who, context = container["name"], container.get("securityContext", {})
            if context.get("privileged"):
                add("high", f"container {who} is privileged and can reach every GPU on the node")
            limits = container.get("resources", {}).get("limits", {})
            for env in container.get("env", []):
                if env["name"] == "NVIDIA_VISIBLE_DEVICES" and env.get("value") not in (None, "", "void", "none") \
                        and not any(is_gpu(r) for r in limits):
                    add("high", f"container {who} asks for GPUs outside the scheduler")
            non_root = context.get("runAsNonRoot", spec.get("securityContext", {}).get("runAsNonRoot"))
            if not non_root:
                add("medium", f"container {who} may run as root")
            if "@sha256:" not in container.get("image", ""):
                add("medium", f"container {who} image is not pinned to a digest")

    for name, spaces in sorted(tenants.items()):
        sharing = nodes[name]["metadata"].get("labels", {}).get("nvidia.com/gpu.sharing-strategy", "none")
        if len(spaces) > 1 and sharing in ("time-slicing", "mps"):
            findings.append(("high", name, f"{sharing} shares GPUs between {', '.join(sorted(spaces))}. "
                                           "Use MIG or whole GPUs to separate tenants"))
    order = {"high": 0, "medium": 1}
    counts = {"nodes": len(gpu_nodes), "pods": gpu_pods}
    return sorted(findings, key=lambda f: (order[f[0]], f[1])), counts
