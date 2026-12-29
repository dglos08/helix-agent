# Helix Agent

Helix Agent runs on demand and collects selected Kubernetes evidence. It reads
node readiness (E1), pod state (E2), warning event metadata (E3), and Deployment
and ReplicaSet state in one evaluation namespace (E5).

A local Ollama model selects findings from a controller-generated catalog.
The agent renders a report with evidence citations and saves it alongside the
evidence JSON. The standalone CLI uses live Kubernetes evidence.

## First-install quickstart

Start with a clean checkout on a Linux host with Docker and the Docker Compose
plugin. Run the setup as the normal deployment user with sudo access to Docker.
The host needs network access to the target Kubernetes API and the registry
hosting the pinned Python base image.

### Prepare the cluster identity

From an administrator workstation, confirm the current Kubernetes context
points to the intended cluster. Review `rbac.example.yaml`, then apply it:

```bash
kubectl config current-context
kubectl apply -f rbac.example.yaml
```

The example creates the `helix-agent` ServiceAccount in `helix-agent` and
grants cluster-wide `list` on nodes, pods, and events. It grants `list` on
Deployments and ReplicaSets only in `helix-agent-eval`. Review the effective
permissions after applying because Kubernetes RBAC grants are additive.

Issue a short-lived token for the example ServiceAccount:

```bash
umask 077
token_file=$(mktemp) &&
kubectl -n helix-agent create token helix-agent --duration=1h > "$token_file"
```

Transfer that file as `token` and your cluster's API CA as `ca.crt` to
`~/.config/helix-agent/` on the Docker host, using a private channel. Set the
directory mode to `0700` and the token mode to `0600`. Remove the temporary
source token after verifying the transfer, and keep credentials outside Git.

### Check available disk space

Before pulling the model, check free space on the filesystem that backs
Docker's data directory:

```bash
docker_root=$(sudo docker info --format '{{.DockerRootDir}}') &&
df -h -- "$docker_root"
```

The model download is about 10 GB. Allow additional space for container
images, build layers, and partially downloaded blobs. If Ollama's model
storage or containerd's image store is on a separate filesystem, check free
space there too. On an LVM-backed VM, the filesystem may use only part of
the provisioned virtual disk.

### Start Ollama and pull the model

The agent shares the Ollama container's network namespace and connects to
it over loopback. The container needs no published ports.

```bash
sudo docker run -d --name ollama -v helix-ollama-models:/root/.ollama ollama/ollama:0.35.1 &&
sudo docker exec ollama ollama pull qwen3.5:9b-q8_0
```

Preflight checks the model tag and digest.

### Build and verify

From the root of the standalone checkout:

```bash
bash prepare.sh
```

The script builds the agent and writes a private `.env` that pins the local
image ID. Before the first run, set the Kubernetes API and service-account
subject in `.env`. Set the evaluation namespace to match the RoleBinding.
The default evaluation namespace is `helix-agent-eval`.

```dotenv
HELIX_KUBE_API=https://kubernetes.example.test:6443
HELIX_KUBE_SUBJECT=system:serviceaccount:example-system:example-reader
HELIX_EVAL_NAMESPACE=example-eval
```

Run preflight and then an assessment while the token is valid:

```bash
sudo docker compose run --rm --pull never --no-deps agent --check &&
sudo docker compose run --rm --pull never --no-deps agent
```

Preflight should pass TLS, authenticated reads, the selected evaluation
namespace's controller reads, and model verification. The assessment should
identify the expected cluster node and evaluation namespace, then print the
saved report and evidence filenames. Both files are under `audit/`.

## License

Licensed under the [Apache License 2.0](LICENSE).
