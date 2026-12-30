# gpu-platform-security-baseline

[![tests](https://github.com/shankarajan/gpu-platform-security-baseline/actions/workflows/tests.yml/badge.svg)](https://github.com/shankarajan/gpu-platform-security-baseline/actions/workflows/tests.yml)

GPU clusters are often built for speed first. This check reads an export from Kubernetes and shows where one team's workload could reach another team's data, the host, or every GPU on the machine.

It never connects to your cluster.

**Jump to:** [Start](#start) · [Architecture](#architecture) · [What it checks](#what-it-checks) · [Sharing GPUs safely](#sharing-gpus-safely) · [Check your cluster](#check-your-own-cluster) · [Beyond Kubernetes](#what-kubernetes-does-not-show) · [Limits](#assumptions-and-limits)

## Start

Requires Python 3.11 or later and has no dependencies.

```bash
git clone https://github.com/shankarajan/gpu-platform-security-baseline.git
cd gpu-platform-security-baseline
python -m gpu_baseline examples/cluster.json --toolkit 1.17.7
```

```text
GPU nodes: 1  GPU pods: 2  Findings: 7
  high   gpu-node-1: time-slicing shares GPUs between team-a, team-b. Use MIG or whole GPUs to separate tenants
  high   team-b/notebook: mounts host path /
  high   team-b/notebook: container jupyter is privileged and can reach every GPU on the node
  high   toolkit 1.17.7: older than 1.17.8, which fixed a container escape
  medium gpu-node-1: no taint, so ordinary workloads can land on this GPU node
  medium team-b/notebook: container jupyter may run as root
  medium team-b/notebook: container jupyter image is not pinned to a digest
```

## Architecture

![Workflow from a read-only cluster export, through checks, to fixes and prevention](docs/architecture.svg)

Open and edit in draw.io: [architecture](https://app.diagrams.net/#Uhttps%3A%2F%2Fraw.githubusercontent.com%2Fshankarajan%2Fgpu-platform-security-baseline%2Fmain%2Fdocs%2Farchitecture.drawio) · [workflow](https://app.diagrams.net/#Uhttps%3A%2F%2Fraw.githubusercontent.com%2Fshankarajan%2Fgpu-platform-security-baseline%2Fmain%2Fdocs%2Fworkflow.drawio)

![Choosing how teams share GPUs, as a flowchart](docs/workflow.svg)

## What it checks

| Finding | Why it matters | Fix |
|---|---|---|
| Privileged container | Bypasses GPU assignment and most container protection | Remove it. The GPU Operator needs it, ordinary workloads do not |
| Host path, PID, IPC or network | A path from the container to the machine | Use normal volumes and pod networking |
| GPUs outside the scheduler | `NVIDIA_VISIBLE_DEVICES` is set with no GPU limit, so the pod may see GPUs it was not given | Request GPUs through `resources.limits` |
| Time-slicing or MPS between namespaces | See [below](#sharing-gpus-safely) | MIG or whole GPUs |
| Old Container Toolkit or GPU Operator | CVE-2025-23266 lets a malicious image take over the host | Update to the version in the latest NVIDIA bulletin |
| May run as root | Makes an escape easier | Set `runAsNonRoot: true` |
| Image not pinned | The image can change without review | Use a digest |
| GPU node without a taint | More workloads on the node means more ways in | Add a `NoSchedule` taint |

| Exit code | Meaning |
|---|---|
| 0 | No findings |
| 1 | At least one finding |
| 2 | The export could not be used, or has no GPU nodes |

## Sharing GPUs safely

| Method | Memory separated? | Good for |
|---|---|---|
| Whole GPU per workload | Yes | Sensitive or demanding work |
| Multi-Instance GPU (MIG) | Yes, in hardware | Several teams on one supported GPU |
| MPS | Limited | One team, many small jobs |
| Time-slicing | No. NVIDIA states there is no memory or fault isolation between replicas | Development, by people who trust each other |

## Check your own cluster

```bash
kubectl get nodes,pods -A -o json > cluster.json
python -m gpu_baseline cluster.json --trusted gpu-operator,kube-system \
  --toolkit 1.19.0 --operator 25.10.0
```

- **Keep `cluster.json` private.** It contains names, images and environment variables, sometimes including secrets. Delete it afterwards.
- To find the toolkit version, run `nvidia-ctk --version` on a GPU node. The versions above are examples.
- Namespaces after `--trusted` are skipped and named in the output, so keep that list short.

## What Kubernetes does not show

Check these by hand:

- [ ] Someone receives NVIDIA security bulletins, and updates have an owner
- [ ] Management controllers (BMC) are on a separate network
- [ ] Model files are treated as sensitive, with access logged
- [ ] The network between GPU nodes is not reachable by other workloads
- [ ] Local disks and GPU memory are cleared between customers
- [ ] Inference endpoints require sign-in, including internal ones
- [ ] Untrusted model formats that can run code, such as pickle, are not loaded

## Assumptions and limits

- The version floor comes from one July 2025 bulletin. Newer problems exist, so passing this check does not mean you are up to date.
- Tenants are assumed to be namespaces.
- Sharing is read from the `nvidia.com/gpu.sharing-strategy` node label, set by GPU Feature Discovery. Without the label, sharing is not detected.
- It covers NVIDIA GPUs. AMD and Intel devices are ignored.
- Tested with made-up exports, not yet with a live cluster.

## File tree

```text
gpu-platform-security-baseline/
├── gpu_baseline/
│   ├── check.py        the rules
│   └── __main__.py     the command line
├── examples/cluster.json   a fictional export
├── tests/test_gpu.py
├── docs/               diagrams, as images and editable draw.io files
└── LICENSE
```

Run the tests with `python -m pip install pytest` and `python -m pytest`.

## Vendor documentation

| Topic | Source |
|---|---|
| The July 2025 bulletin | [NVIDIA security bulletin](https://nvidia.custhelp.com/app/answers/detail/a_id/5659) |
| Sharing | [Time-slicing GPUs in Kubernetes](https://docs.nvidia.com/datacenter/cloud-native/gpu-operator/latest/gpu-sharing.html) |
| MIG | [Multi-Instance GPU user guide](https://docs.nvidia.com/datacenter/tesla/mig-user-guide/latest/introduction.html) |
| Pods | [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) |

## Related projects

- [ai-capacity-planner](https://github.com/shankarajan/ai-capacity-planner): how many GPUs you need, and what they cost
- [enterprise-ops-skills](https://github.com/shankarajan/enterprise-ops-skills): review a design with Claude or Copilot

## Questions and contributions

Issues and pull requests are welcome. Please leave out real cluster exports and anything confidential. If this helped you, a star helps others find it.

## License and trademarks

[MIT](LICENSE). This is an independent project, not affiliated with or endorsed by any vendor named here. Diagrams were made with draw.io. Product names and icons belong to their owners.
