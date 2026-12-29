"""Selected evaluation-controller reads and UID links. No writes, selectors or logs."""

from datetime import datetime, timezone
import json
import re
import urllib.parse

from manifest_source import NAMESPACE, safe_image

MAX_OBJECTS = 500
DETAIL_BYTES = 8000
KINDS = {"deployments": "Deployment", "replicasets": "ReplicaSet"}


def now():
    return datetime.now(timezone.utc).isoformat()


def require(value):
    if not value:
        raise ValueError("Invalid selected evaluation workload data.")


def name(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", value))


def uid(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9-]{1,128}", value))


def count(value):
    return value if type(value) is int and 0 <= value <= 2**63 - 1 else None


def owner(metadata, kind):
    """Never infer controller identity from names, labels or non-controller refs."""
    refs = metadata.get("ownerReferences", [])
    if refs == []:
        return {"owner_state": "none"}
    if not isinstance(refs, list) or len(refs) > 8:
        return {"owner_state": "unsupported_or_ambiguous"}
    controllers = [r for r in refs if isinstance(r, dict) and r.get("controller") is True]
    if len(controllers) != 1:
        return {"owner_state": "unsupported_or_ambiguous"}
    ref = controllers[0]
    if ref.get("apiVersion") != "apps/v1" or ref.get("kind") != kind or not name(ref.get("name")) or not uid(ref.get("uid")):
        return {"owner_state": "unsupported_or_ambiguous"}
    return {"owner_state": "supported", "controller_owner": {
        "api_version": "apps/v1", "kind": kind, "name": ref["name"], "uid": ref["uid"],
    }}


def project(obj, kind, namespace=NAMESPACE):
    # The fixed endpoint and validated typed-list envelope establish the item
    # type. API list items can omit TypeMeta; explicit conflicting values fail.
    require(kind in KINDS.values() and isinstance(obj, dict))
    require(obj.get("apiVersion", "apps/v1") == "apps/v1" and obj.get("kind", kind) == kind)
    meta, spec, status = (obj.get(k, {}) for k in ("metadata", "spec", "status"))
    require(all(isinstance(v, dict) for v in (meta, spec, status)))
    require(meta.get("namespace") == namespace and name(meta.get("name")) and uid(meta.get("uid")))
    template = spec.get("template", {})
    require(isinstance(template, dict))
    template = template.get("spec", {})
    require(isinstance(template, dict))
    containers, truncated = [], False
    for key, group in (("containers", "regular"), ("initContainers", "init")):
        values = template.get(key, [])
        require(isinstance(values, list))
        truncated |= len(values) > 8
        for index, value in enumerate(values[:8]):
            require(isinstance(value, dict))
            containers.append({"container_type": group, "name": value.get("name") if name(value.get("name")) else None,
                               "index": index, "image": value.get("image") if safe_image(value.get("image")) else None})
    conditions = []
    values = status.get("conditions", [])
    require(isinstance(values, list))
    for condition in values:
        require(isinstance(condition, dict))
        if condition.get("type") in {"Available", "Progressing", "ReplicaFailure"}:
            reason = condition.get("reason")
            conditions.append({"type": condition["type"], "status": condition.get("status") if condition.get("status") in {"True", "False", "Unknown"} else "Unknown",
                               "reason": reason if isinstance(reason, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,100}", reason) else None})
    require(len(conditions) <= 8)
    result = {"namespace": namespace, "name": meta["name"], "uid": meta["uid"],
              "generation": count(meta.get("generation")), "observed_generation": count(status.get("observedGeneration")),
              "desired": count(spec.get("replicas")), "replicas": count(status.get("replicas", 0)),
              "ready": count(status.get("readyReplicas", 0)), "available": count(status.get("availableReplicas", 0)),
              "terminating": bool(meta.get("deletionTimestamp")), "conditions": conditions,
              "containers": containers, "container_details_truncated": truncated}
    if kind == "Deployment":
        result.update(updated=count(status.get("updatedReplicas", 0)), paused=spec.get("paused", False) is not False)
    else:
        result.update(owner(meta, "Deployment"))
    return result


def rollout(item):
    """Selected API counts only; never an endpoint-availability assertion."""
    fields = ("generation", "observed_generation", "desired", "replicas", "ready", "available", "updated")
    if any(item.get(k) is None for k in fields):
        return "unknown"
    if item["terminating"] or item["paused"]:
        return "terminating_or_paused"
    if item["observed_generation"] != item["generation"]:
        return "generation_not_observed"
    if any(c["status"] == "Unknown" for c in item["conditions"]):
        return "unknown"
    if any((c["type"] == "ReplicaFailure" and c["status"] == "True") or
           (c["type"] in {"Progressing", "Available"} and c["status"] == "False") for c in item["conditions"]):
        return "controller_signal"
    if all(item[k] == item["desired"] for k in ("replicas", "ready", "available", "updated")):
        return "selected_counts_match"
    return "selected_counts_differ"


def collect(kube, namespace=NAMESPACE):
    """Read Deployments and ReplicaSets in the operator-selected namespace."""
    require(isinstance(namespace, str) and
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", namespace))
    result = {"tool": "eval_workloads", "evidence_id": "E5", "namespace": namespace, "started_at": now()}
    for resource, kind in KINDS.items():
        objects, continuation = [], ""
        started = now()
        for _ in range(5):
            query = {"limit": 100}
            if continuation:
                query["continue"] = continuation
            page = kube.request(f"/apis/apps/v1/namespaces/{namespace}/{resource}?" + urllib.parse.urlencode(query))
            require(isinstance(page, dict) and page.get("apiVersion") == "apps/v1"
                    and page.get("kind") == kind + "List" and isinstance(page.get("items"), list))
            objects.extend(page["items"])
            metadata = page.get("metadata", {})
            require(isinstance(metadata, dict))
            continuation = metadata.get("continue", "")
            require(isinstance(continuation, str) and len(continuation) <= 4096)
            if not continuation or len(objects) >= MAX_OBJECTS:
                break
        items = [project(obj, kind, namespace) for obj in objects[:MAX_OBJECTS]]
        require(len({i["name"] for i in items}) == len(items) and len({i["uid"] for i in items}) == len(items))
        if kind == "Deployment":
            items.sort(key=lambda i: (rollout(i) == "selected_counts_match", i["name"], i["uid"]))
        else:
            items.sort(key=lambda i: (i["name"], i["uid"]))
        result[resource] = {"started_at": started, "finished_at": now(), "api_complete": not continuation and len(objects) <= MAX_OBJECTS,
                            "output_truncated": False, "objects_examined": len(items), "items": items}
        while len(json.dumps(result[resource], ensure_ascii=True)) > DETAIL_BYTES and result[resource]["items"]:
            result[resource]["items"].pop()
            result[resource]["output_truncated"] = True
        result[resource]["items_returned"] = len(result[resource]["items"])
    result.update(finished_at=now(), api_complete=all(result[k]["api_complete"] for k in KINDS),
                  output_truncated=any(result[k]["output_truncated"] for k in KINDS))
    return result


def complete(snapshot):
    return bool(snapshot and snapshot.get("api_complete") and not snapshot.get("output_truncated"))


def resolve(snapshot, pod):
    """UID reference consistency across separately read objects, not an atomic proof."""
    namespace = (snapshot or {}).get("namespace", NAMESPACE)
    if pod.get("namespace") != namespace or pod.get("owner_state") == "none":
        return None
    if not uid(pod.get("uid")):
        return {"status": "pod_identity_unresolved"}
    if pod.get("owner_state") != "supported":
        return {"status": "unsupported_or_ambiguous_owner"}
    if not complete(snapshot):
        return {"status": "controller_coverage_unavailable"}
    if pod.get("terminating_since"):
        return {"status": "terminating_object"}
    ref = pod.get("controller_owner", {})
    matches = [r for r in snapshot["replicasets"]["items"] if
               r["namespace"] == namespace and r["name"] == ref.get("name") and r["uid"] == ref.get("uid")]
    if len(matches) != 1:
        return {"status": "replicaset_identity_unresolved"}
    rs = matches[0]
    if rs["owner_state"] != "supported":
        return {"status": "deployment_reference_unresolved"}
    ref = rs.get("controller_owner", {})
    matches = [d for d in snapshot["deployments"]["items"] if
               d["namespace"] == namespace and d["name"] == ref.get("name") and d["uid"] == ref.get("uid")]
    if len(matches) != 1:
        return {"status": "deployment_identity_unresolved"}
    deployment = matches[0]
    if rs["terminating"] or deployment["terminating"]:
        return {"status": "terminating_object"}
    return {"status": "uid_chain_matched", "replicaset": rs, "deployment": deployment}


def compare(source, resolution, pull):
    if not resolution or resolution["status"] != "uid_chain_matched" or not source or source.get("status") != "available":
        return None
    rs, deployment = resolution["replicaset"], resolution["deployment"]
    if any(v.get("container_details_truncated") for v in (rs, deployment)):
        return {"status": "live_template_unresolved"}
    if any(v.get("generation") is None or v.get("observed_generation") != v.get("generation") for v in (rs, deployment)):
        return {"status": "live_template_unresolved"}
    for obj in (rs, deployment):
        containers = [c for c in obj["containers"] if c["container_type"] == pull["container_type"] and c["name"] == pull["container"]]
        if len(containers) != 1 or not pull.get("image") or containers[0]["image"] != pull["image"]:
            return {"status": "live_template_disagreement"}
    matches = [r for r in source["bundle"]["resources"] if r["kind"] == "Deployment" and
               r["namespace"] == NAMESPACE and r["name"] == deployment["name"]]
    if len(matches) != 1:
        return {"status": "deployment_absent"}
    resource = matches[0]
    containers = [c for c in resource["containers"] if c["container_type"] == pull["container_type"] and c["name"] == pull["container"]]
    if len(containers) != 1:
        return {"status": "container_absent"}
    container = containers[0]
    group = "containers" if container["container_type"] == "regular" else "initContainers"
    return {"status": "same_image" if container["image"] == pull["image"] else "different_image",
            "file": resource["file"], "pointer": f"/spec/template/spec/{group}/{container['index']}/image",
            "source_image": container["image"]}
