"""Fixed-boundary, operator-supplied Git projections. No Git or network in runtime."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat

REPOSITORY = "https://example.invalid/helix-agent-fixture.git"
SOURCE_PATH = "fixtures/helix-agent-eval"
NAMESPACE = "helix-agent-eval"
BUNDLE_NAME = "eval-manifests.json"
MAX_BYTES = 65536
MAX_AGE_HOURS = 24
NAME = r"[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?"
FILE = r"[a-z0-9][a-z0-9.-]{0,79}\.ya?ml"


class SourceError(ValueError):
    pass


def require(condition):
    if not condition:
        raise SourceError("Manifest snapshot does not meet the fixed source contract.")


def exact(value, keys):
    require(isinstance(value, dict) and set(value) == set(keys))


def safe_image(value):
    if (not isinstance(value, str) or len(value) > 512 or "://" in value
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]*", value)):
        return False
    return "@" not in value or (value.count("@") == 1 and bool(
        re.fullmatch(r"sha256:[a-fA-F0-9]{64}", value.rsplit("@", 1)[1])))


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def validate_bundle(bundle):
    exact(bundle, ("schema", "repository", "revision", "exported_at", "kustomization", "resources"))
    require(type(bundle["schema"]) is int and bundle["schema"] in {1, 2})
    require(bundle["repository"] == REPOSITORY)
    require(isinstance(bundle["revision"], str) and re.fullmatch(r"[a-f0-9]{40}", bundle["revision"]))
    require(isinstance(bundle["exported_at"], str))
    try:
        at = datetime.fromisoformat(bundle["exported_at"].replace("Z", "+00:00"))
        require(at.tzinfo is not None)
    except (ValueError, OverflowError):
        raise SourceError("Invalid export time.") from None
    validate_file(bundle["kustomization"], "kustomization.yaml")
    resources = bundle["resources"]
    require(isinstance(resources, list) and 1 <= len(resources) <= 32)
    paths, identities = set(), set()
    for resource in resources:
        exact(resource, ("file", "api_version", "kind", "namespace", "name", "containers"))
        validate_file(resource["file"])
        path = resource["file"]["path"]
        require(path not in paths and path != bundle["kustomization"]["path"])
        paths.add(path)
        kind, namespace, name = resource["kind"], resource["namespace"], resource["name"]
        require(isinstance(kind, str) and kind in {"Namespace", "ResourceQuota", "NetworkPolicy", "Pod", "Deployment"})
        require(kind != "Deployment" or bundle["schema"] == 2)
        require(isinstance(name, str) and re.fullmatch(NAME, name))
        require(namespace == ("" if kind == "Namespace" else NAMESPACE))
        require(kind != "Namespace" or name == NAMESPACE)
        require(resource["api_version"] == ("apps/v1" if kind == "Deployment" else
                "networking.k8s.io/v1" if kind == "NetworkPolicy" else "v1"))
        identity = kind, namespace, name
        require(identity not in identities)
        identities.add(identity)
        containers = resource["containers"]
        require(isinstance(containers, list) and len(containers) <= 8)
        require(kind in {"Pod", "Deployment"} or not containers)
        require(kind not in {"Pod", "Deployment"} or any(c.get("container_type") == "regular" for c in containers if isinstance(c, dict)))
        names, indexes = set(), {"regular": 0, "init": 0}
        for container in containers:
            exact(container, ("container_type", "name", "index", "image"))
            group = container["container_type"]
            require(isinstance(group, str) and group in indexes)
            require(type(container["index"]) is int and container["index"] == indexes[group])
            indexes[group] += 1
            require(isinstance(container["name"], str) and re.fullmatch(NAME, container["name"]))
            require((group, container["name"]) not in names and safe_image(container["image"]))
            names.add((group, container["name"]))
    return at.astimezone(timezone.utc)


def validate_file(value, filename=None):
    exact(value, ("path", "blob_oid", "sha256"))
    path = value["path"]
    require(isinstance(path, str) and path.startswith(SOURCE_PATH + "/"))
    tail = path[len(SOURCE_PATH) + 1:]
    require(bool(re.fullmatch(FILE, tail)) and (filename is None or tail == filename))
    require(isinstance(value["blob_oid"], str) and re.fullmatch(r"[a-f0-9]{40}", value["blob_oid"]))
    require(isinstance(value["sha256"], str) and re.fullmatch(r"[a-f0-9]{64}", value["sha256"]))


def load_source(directory):
    """Read once from a fixed filename; invalid/old sources never supply correlations."""
    now = datetime.now(timezone.utc)
    result = {"evidence_id": "E4", "tool": "manifest_snapshot", "finished_at": now.isoformat(),
              "status": "absent", "repository": REPOSITORY, "source_path": SOURCE_PATH}
    try:
        fd = os.open(Path(directory) / BUNDLE_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            require(stat.S_ISREG(os.fstat(handle.fileno()).st_mode))
            raw = handle.read(MAX_BYTES + 1)
        require(len(raw) <= MAX_BYTES)
        bundle = json.loads(raw, object_pairs_hook=no_duplicates)
        at = validate_bundle(bundle)
        if at > now + timedelta(minutes=5) or at < now - timedelta(hours=MAX_AGE_HOURS):
            result["status"] = "stale_or_future"
        else:
            result.update(status="available", bundle_sha256=hashlib.sha256(raw).hexdigest(), bundle=bundle)
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        result["status"] = "invalid_or_unreadable"
    return result


def correlate(source, pod, pull):
    """A lexical source candidate, never an assertion of deployed ownership/revision."""
    if not source or source["status"] != "available" or pod.get("namespace") != NAMESPACE:
        return None
    if pod.get("owner_state", "none") != "none":
        return None  # Controller-owned/ambiguous Pods never fall back to a bare-Pod name match.
    resources = source["bundle"]["resources"]
    match = next((r for r in resources if r["kind"] == "Pod" and r["namespace"] == pod["namespace"]
                  and r["name"] == pod["name"]), None)
    if match is None:
        return {"status": "pod_absent"}
    container = next((c for c in match["containers"] if c["container_type"] == pull["container_type"]
                      and c["name"] == pull["container"]), None)
    if container is None:
        return {"status": "container_absent", "file": match["file"]}
    group = "containers" if container["container_type"] == "regular" else "initContainers"
    return {"status": "same_image" if container["image"] == pull.get("image") else "different_or_unavailable_image",
            "file": match["file"], "pointer": f"/spec/{group}/{container['index']}/image",
            "source_image": container["image"]}
