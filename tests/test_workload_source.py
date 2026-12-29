"""Runtime controller-boundary tests: stdlib only; no cluster or network."""

from copy import deepcopy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch

import agent
import manifest_source as manifests
import workload_source as workloads
import test_agent as baseline


def reference(kind, name, uid):
    return {"apiVersion": "apps/v1", "kind": kind, "name": name, "uid": uid, "controller": True}


def controller(kind, name, uid):
    obj = {"apiVersion": "apps/v1", "kind": kind,
           "metadata": {"namespace": manifests.NAMESPACE, "name": name, "uid": uid, "generation": 2,
                        "annotations": {"private": "PRIVATE_ANNOTATION"}},
           "spec": {"replicas": 1, "template": {"spec": {"containers": [{"name": "web", "image": "nginx:missing",
                        "env": [{"name": "PASSWORD", "value": "PRIVATE_ENV"}],
                        "command": ["PRIVATE_COMMAND"]}], "imagePullSecrets": [{"name": "PRIVATE_SECRET"}]}}},
           "status": {"observedGeneration": 2, "replicas": 1, "readyReplicas": 0, "availableReplicas": 0,
                      "updatedReplicas": 1, "conditions": [{"type": "Available", "status": "False",
                                                          "message": "PRIVATE_MESSAGE", "reason": "MinimumReplicasUnavailable"}]}}
    if kind == "ReplicaSet":
        obj["metadata"]["ownerReferences"] = [reference("Deployment", "eval-web", "deployment-uid")]
    return obj


def fixture():
    kube = baseline.FakeKube()
    p = baseline.pod("eval-web-rs-pod", "Pending")
    p["metadata"].update(namespace=manifests.NAMESPACE, uid="pod-uid",
                         ownerReferences=[reference("ReplicaSet", "eval-web-rs", "replicaset-uid")])
    p["spec"]["containers"][0]["image"] = "nginx:missing"
    p["status"]["containerStatuses"][0]["state"] = {"waiting": {"reason": "ImagePullBackOff"}}
    kube.objects["pods"].append(p)
    kube.objects["deployments"] = [controller("Deployment", "eval-web", "deployment-uid")]
    kube.objects["replicasets"] = [controller("ReplicaSet", "eval-web-rs", "replicaset-uid")]
    # Match the observed raw API lists, not kubectl's individual-object output.
    for resource in ("deployments", "replicasets"):
        for item in kube.objects[resource]:
            item.pop("apiVersion")
            item.pop("kind")
    bundle = baseline.source_bundle()
    bundle["schema"] = 2
    r = bundle["resources"][0]
    r.update(kind="Deployment", api_version="apps/v1", name="eval-web")
    r["containers"] = [{"container_type": "regular", "name": "web", "index": 0, "image": "nginx:missing"}]
    source = {"tool": "manifest_snapshot", "evidence_id": "E4", "status": "available", "bundle": bundle,
              "bundle_sha256": "a" * 64, "finished_at": agent.timestamp()}
    return kube, p, source


def prepared():
    kube, p, source = fixture()
    snapshot = workloads.collect(kube)
    pod = agent.project_pod(p)
    return kube, pod, source, snapshot


class WorkloadBoundaryTests(unittest.TestCase):
    def test_fixed_namespaced_gets_projection_and_unique_evidence_id(self):
        kube, pod, source, snapshot = prepared()
        self.assertEqual([r[0].split("?")[0] for r in kube.requests], [
            "/apis/apps/v1/namespaces/helix-agent-eval/deployments",
            "/apis/apps/v1/namespaces/helix-agent-eval/replicasets"])
        self.assertTrue(all(payload is None for _, payload in kube.requests))
        self.assertEqual(snapshot["evidence_id"], "E5")
        self.assertTrue(workloads.complete(snapshot))
        for private in ("PRIVATE_", "PASSWORD", "imagePullSecrets", "annotations", '"command"'):
            self.assertNotIn(private, agent.encode(snapshot))
        self.assertEqual(len(agent.TOOLS), 3)
        self.assertNotIn("list_deployments", agent.encode(agent.TOOLS))

    def test_uid_chain_and_source_pointer_have_all_supporting_citations(self):
        kube, pod, source, snapshot = prepared()
        manifests.validate_bundle(source["bundle"])
        resolution = workloads.resolve(snapshot, pod)
        self.assertEqual(resolution["status"], "uid_chain_matched")
        compared = workloads.compare(source, resolution, pod["image_pulls"][0])
        self.assertEqual(compared["status"], "same_image")
        self.assertEqual(compared["pointer"], "/spec/template/spec/containers/0/image")
        catalog = agent.report_catalog(baseline.collected(kube).cache, source, snapshot)
        report = agent.render_report({"finding_ids": catalog["required_finding_ids"], "next_check_ids": []}, catalog)
        self.assertIn('ReplicaSet "eval-web-rs", UID="replicaset-uid"', report)
        self.assertIn('Deployment "eval-web", UID="deployment-uid"', report)
        self.assertIn("[E2][E5]", report)
        self.assertIn("[E4][E2][E5]", report)
        self.assertIn("/spec/template/spec/containers/0/image", report)
        self.assertIn("not authenticated Git ownership", report)
        self.assertNotIn("PRIVATE_", report)

    def test_recreated_replicaset_or_deployment_never_matches_by_name(self):
        for key in ("replicasets", "deployments"):
            _, pod, _, snapshot = prepared()
            snapshot[key]["items"][0]["uid"] = "recreated-uid"
            self.assertNotEqual(workloads.resolve(snapshot, pod)["status"], "uid_chain_matched")

    def test_wrong_namespace_missing_uid_and_unsupported_owner_do_not_resolve(self):
        _, pod, _, snapshot = prepared()
        other = deepcopy(pod); other["namespace"] = "nextcloud"
        self.assertIsNone(workloads.resolve(snapshot, other))
        for change in ({"uid": None}, {"owner_state": "unsupported_or_ambiguous"}, {"controller_owner": {}}):
            candidate = {**pod, **change}
            self.assertNotEqual(workloads.resolve(snapshot, candidate)["status"], "uid_chain_matched")

    def test_owner_references_require_one_supported_controlling_reference(self):
        valid = reference("ReplicaSet", "rs", "uid")
        for refs in ([{**valid, "controller": False}], [{**valid, "controller": 1}],
                     [valid, valid], [{**valid, "kind": "Job"}], [{**valid, "apiVersion": "apps/v1beta1"}],
                     [{**valid, "uid": ""}], "not-a-list", [None]):
            projected = workloads.owner({"ownerReferences": refs}, "ReplicaSet")
            self.assertEqual(projected["owner_state"], "unsupported_or_ambiguous")
        self.assertEqual(workloads.owner({}, "ReplicaSet"), {"owner_state": "none"})

    def test_owned_pod_cannot_fall_back_to_same_name_bare_pod_source(self):
        _, pod, source, snapshot = prepared()
        source["bundle"]["resources"][0].update(kind="Pod", api_version="v1", name=pod["name"])
        self.assertIsNone(manifests.correlate(source, pod, pod["image_pulls"][0]))
        pod["owner_state"] = "unsupported_or_ambiguous"
        self.assertIsNone(manifests.correlate(source, pod, pod["image_pulls"][0]))

    def test_incomplete_and_truncated_controller_coverage_refuse_source_links(self):
        for field, value in (("api_complete", False), ("output_truncated", True)):
            kube, pod, source, snapshot = prepared()
            snapshot[field] = value
            self.assertEqual(workloads.resolve(snapshot, pod)["status"], "controller_coverage_unavailable")
            catalog = agent.report_catalog(baseline.collected(kube).cache, source, snapshot)
            self.assertEqual(catalog["observation"], agent.OBSERVATIONS["unknown"])

    def test_terminating_objects_refuse_links(self):
        for target in ("pod", "replicasets", "deployments"):
            _, pod, _, snapshot = prepared()
            if target == "pod":
                pod["terminating_since"] = agent.timestamp()
            else:
                snapshot[target]["items"][0]["terminating"] = True
            self.assertEqual(workloads.resolve(snapshot, pod)["status"], "terminating_object")

    def test_old_replicaset_template_and_changed_live_container_refuse_source_field(self):
        for kind in ("replicasets", "deployments"):
            _, pod, source, snapshot = prepared()
            snapshot[kind]["items"][0]["containers"][0]["image"] = "nginx:new"
            resolution = workloads.resolve(snapshot, pod)
            self.assertEqual(workloads.compare(source, resolution, pod["image_pulls"][0])["status"], "live_template_disagreement")

    def test_unobserved_generation_and_partial_container_projection_refuse_source_field(self):
        for kind in ("replicasets", "deployments"):
            for key, value in (("observed_generation", 1), ("generation", None), ("container_details_truncated", True)):
                _, pod, source, snapshot = prepared()
                snapshot[kind]["items"][0][key] = value
                self.assertEqual(workloads.compare(source, workloads.resolve(snapshot, pod), pod["image_pulls"][0])["status"],
                                 "live_template_unresolved")

    def test_absent_source_container_and_differing_source_image_are_explicit(self):
        _, pod, source, snapshot = prepared()
        resolution = workloads.resolve(snapshot, pod)
        resource = source["bundle"]["resources"][0]
        resource["containers"][0]["image"] = "nginx:other"
        self.assertEqual(workloads.compare(source, resolution, pod["image_pulls"][0])["status"], "different_image")
        resource["containers"][0]["name"] = "other"
        self.assertEqual(workloads.compare(source, resolution, pod["image_pulls"][0])["status"], "container_absent")
        resource["name"] = "other"
        self.assertEqual(workloads.compare(source, resolution, pod["image_pulls"][0])["status"], "deployment_absent")

    def test_init_container_pointer_is_template_pointer(self):
        _, pod, source, snapshot = prepared()
        for group in ("replicasets", "deployments"):
            snapshot[group]["items"][0]["containers"][0]["container_type"] = "init"
        source["bundle"]["resources"][0]["containers"][0]["container_type"] = "init"
        pull = {**pod["image_pulls"][0], "container_type": "init"}
        result = workloads.compare(source, workloads.resolve(snapshot, pod), pull)
        self.assertEqual(result["pointer"], "/spec/template/spec/initContainers/0/image")

    def test_selected_rollout_counts_do_not_mask_lag_pause_or_failure(self):
        _, _, _, snapshot = prepared()
        item = snapshot["deployments"]["items"][0]
        self.assertEqual(workloads.rollout(item), "controller_signal")
        item.update(ready=1, available=1, conditions=[])
        self.assertEqual(workloads.rollout(item), "selected_counts_match")
        for change in ({"observed_generation": 1}, {"updated": 0}, {"paused": True}, {"generation": None}):
            self.assertNotEqual(workloads.rollout({**item, **change}), "selected_counts_match")
        self.assertIsNone(workloads.count(True))
        self.assertIsNone(workloads.count(-1))

    def test_nonempty_controller_signals_change_otherwise_clear_observation(self):
        _, _, _, snapshot = prepared()
        core = baseline.collected().cache
        catalog = agent.report_catalog(core, workload_source=snapshot)
        self.assertEqual(catalog["observation"], agent.OBSERVATIONS["review"])
        snapshot["deployments"]["items"][0]["generation"] = None
        self.assertEqual(agent.report_catalog(core, workload_source=snapshot)["observation"], agent.OBSERVATIONS["unknown"])

    def test_pages_and_object_limit_preserve_coverage_flags(self):
        class Pages:
            def __init__(self): self.paths = []
            def request(self, path):
                self.paths.append(path)
                if "/replicasets?" in path: return {"apiVersion": "apps/v1", "kind": "ReplicaSetList", "items": [], "metadata": {}}
                i = len(self.paths)
                return {"apiVersion": "apps/v1", "kind": "DeploymentList", "items": [controller("Deployment", f"d-{i}", f"uid-{i}")],
                        "metadata": {"continue": "next" if i == 1 else ""}}
        kube = Pages(); snapshot = workloads.collect(kube)
        self.assertEqual(snapshot["deployments"]["objects_examined"], 2)
        self.assertIn("continue=next", kube.paths[1])
        with patch.object(workloads, "MAX_OBJECTS", 1):
            limited = workloads.collect(Pages())
        self.assertFalse(limited["api_complete"])
        self.assertEqual(limited["deployments"]["objects_examined"], 1)

    def test_detail_limit_is_explicit_and_never_supports_correlation(self):
        kube, p, source = fixture()
        with patch.object(workloads, "DETAIL_BYTES", 250):
            snapshot = workloads.collect(kube)
        self.assertTrue(snapshot["output_truncated"])
        self.assertEqual(workloads.resolve(snapshot, agent.project_pod(p))["status"], "controller_coverage_unavailable")

    def test_malformed_cross_namespace_wrong_kind_duplicate_identity_refused(self):
        for change in ({"kind": "Secret"}, {"apiVersion": "apps/v1beta1"}, {"spec": {"template": None}}):
            kube, _, _ = fixture(); kube.objects["deployments"][0].update(change)
            with self.assertRaises((ValueError, TypeError)): workloads.collect(kube)
        kube, _, _ = fixture(); kube.objects["deployments"][0]["metadata"]["namespace"] = "nextcloud"
        with self.assertRaises(ValueError): workloads.collect(kube)
        kube, _, _ = fixture(); kube.objects["deployments"] *= 2
        with self.assertRaises(ValueError): workloads.collect(kube)
        kube, _, _ = fixture(); kube.objects["deployments"][0]["status"]["conditions"] = None
        with self.assertRaises(ValueError): workloads.collect(kube)
        class MalformedPage:
            def request(self, path): return {"apiVersion": "apps/v1", "kind": "DeploymentList", "items": [], "metadata": None}
        with self.assertRaises(ValueError): workloads.collect(MalformedPage())

    def test_typed_envelope_supports_omitted_and_explicit_matching_item_types(self):
        for mode in ("omitted", "explicit", "api_only", "kind_only"):
            kube, p, source = fixture()
            for resource, kind in workloads.KINDS.items():
                item = kube.objects[resource][0]
                if mode in {"explicit", "api_only"}: item["apiVersion"] = "apps/v1"
                if mode in {"explicit", "kind_only"}: item["kind"] = kind
            snapshot = workloads.collect(kube)
            resolution = workloads.resolve(snapshot, agent.project_pod(p))
            self.assertEqual(resolution["status"], "uid_chain_matched")
            self.assertEqual(workloads.compare(source, resolution, agent.project_pod(p)["image_pulls"][0])["status"], "same_image")

    def test_missing_wrong_or_null_envelope_types_are_rejected_on_every_page(self):
        for field, value in (("apiVersion", None), ("apiVersion", "apps/v1beta1"),
                             ("kind", None), ("kind", "SecretList"), ("kind", "ReplicaSetList")):
            class WrongEnvelope(baseline.FakeKube):
                def request(self, path, payload=None, timeout=10):
                    page = super().request(path, payload, timeout)
                    page[field] = value
                    return page
            with self.assertRaises(ValueError): workloads.collect(WrongEnvelope())
        class MissingEnvelope:
            def request(self, path): return {"items": [], "metadata": {}}
        with self.assertRaises(ValueError): workloads.collect(MissingEnvelope())
        class ChangedPage:
            def __init__(self): self.calls = 0
            def request(self, path):
                self.calls += 1
                return {"apiVersion": "apps/v1", "kind": "DeploymentList" if self.calls == 1 else "ReplicaSetList",
                        "items": [], "metadata": {"continue": "next" if self.calls == 1 else ""}}
        with self.assertRaises(ValueError): workloads.collect(ChangedPage())

    def test_explicit_item_type_conflicts_or_nulls_are_never_defaulted(self):
        for resource in workloads.KINDS:
            for field, value in (("apiVersion", None), ("apiVersion", "apps/v1beta1"), ("kind", None), ("kind", "Secret")):
                kube, _, _ = fixture()
                kube.objects[resource][0][field] = value
                with self.assertRaises(ValueError): workloads.collect(kube)

    def test_main_persists_live_E5_and_controller_citations(self):
        kube, _, _ = fixture()
        snapshot = workloads.collect(kube)
        core = baseline.collected(kube).cache
        selection = baseline.decision(core, workload_source=snapshot)
        model = baseline.FakeOllama([
            {"models": [{"name": agent.MODEL, "digest": agent.MODEL_DIGEST}]},
            baseline.reply(calls=[baseline.tool_call(n) for n in agent.LIMITS]), baseline.reply(selection)])
        with tempfile.TemporaryDirectory() as td:
            output, errors = io.StringIO(), io.StringIO()
            with patch.dict(os.environ, {"HELIX_AUDIT_DIR": td}), \
                 patch.object(agent, "load_source", side_effect=AssertionError("CLI must not load Git snapshots")), \
                 patch.object(agent, "load_kube", return_value=(kube, agent.utcnow() + agent.timedelta(hours=1))), \
                 patch.object(agent, "JsonHTTP", return_value=model), redirect_stdout(output), redirect_stderr(errors):
                self.assertEqual(agent.main([]), 0, errors.getvalue())
            stored = json.loads(next(Path(td).glob("run-*.json")).read_bytes())
            report = next(Path(td).glob("report-*.md")).read_text()
            self.assertEqual({e["evidence_id"] for e in stored["evidence"]}, {"E1", "E2", "E3", "E5"})
            self.assertIn("[E2][E5]", report)
            self.assertNotIn("[E4]", report)
            self.assertIn("eval_workloads at", report)
            self.assertNotIn("PRIVATE_", report + json.dumps(stored))

    def test_controller_API_failure_never_publishes_a_success_report(self):
        class Denied:
            def request(self, path): raise agent.AgentError("HTTP 403")
        with tempfile.TemporaryDirectory() as td:
            output, errors = io.StringIO(), io.StringIO()
            with patch.dict(os.environ, {"HELIX_AUDIT_DIR": td}), \
                 patch.object(agent, "load_kube", return_value=(Denied(), agent.utcnow() + agent.timedelta(hours=1))), \
                 redirect_stdout(output), redirect_stderr(errors):
                self.assertEqual(agent.main(["--check"]), 2)
            self.assertEqual(output.getvalue(), "")
            self.assertFalse(list(Path(td).glob("report-*.md")))
            self.assertIn('"event":"run_failed"', (Path(td)/"audit.jsonl").read_text())

    def test_representative_42_pod_report_fits_existing_model_budget(self):
        kube, _, source = fixture()
        affected = kube.objects["pods"][-1]
        kube.objects["pods"] = [baseline.pod(f"running-{i}") for i in range(30)] + [
            baseline.pod(f"completed-{i}", "Succeeded") for i in range(11)] + [affected]
        snapshot = workloads.collect(kube)
        expected = baseline.collected(kube).cache
        self.assertFalse(expected["list_pods"]["output_truncated"])
        model = baseline.FakeOllama([
            baseline.reply(calls=[baseline.tool_call(n) for n in agent.LIMITS]),
            baseline.reply(baseline.decision(expected, manifest_source=source, workload_source=snapshot))])
        with tempfile.TemporaryDirectory() as td:
            collector = agent.Collector(kube, source, snapshot)
            report = agent.run_agent(model, collector, agent.Audit(Path(td), "bounded"), "Assess collected evidence")
        self.assertIn("[E4][E2][E5]", report)
        self.assertTrue(all(len(agent.encode(payload["messages"])) <= 26000 for _, payload in model.requests))

    def test_controller_citation_id_collision_is_refused(self):
        kube, _, source, snapshot = prepared()
        snapshot["evidence_id"] = "E4"
        with self.assertRaises(agent.AgentError):
            agent.report_catalog(baseline.collected(kube).cache, source, snapshot)


class ReportContextTests(unittest.TestCase):
    def test_controller_only_report_uses_live_context(self):
        _, _, _, snapshot = prepared()
        snapshot["namespace"] = "helix-sandbox-eval"
        catalog = agent.report_catalog(baseline.collected().cache, workload_source=snapshot)
        self.assertNotIn("C12", catalog["next_checks"])

        selection = {
            "finding_ids": catalog["required_finding_ids"],
            "next_check_ids": ["C13"],
        }
        report = agent.render_report(selection, catalog)

        self.assertIn("recheck the live Deployment, ReplicaSet, and Pod UIDs", report)
        self.assertNotIn("Argo", report)
        self.assertIn("in this run: helix-sandbox-eval. Controller reads", report)


class ConfiguredNamespaceTests(unittest.TestCase):
    def test_collection_uses_configured_namespace_and_rejects_foreign_objects(self):
        from unittest.mock import Mock

        namespace = "helix-sandbox-eval"
        kube = Mock()
        kube.request.side_effect = [
            {"apiVersion": "apps/v1", "kind": "DeploymentList", "items": []},
            {"apiVersion": "apps/v1", "kind": "ReplicaSetList", "items": []},
        ]

        snapshot = workloads.collect(kube, namespace)
        self.assertEqual(snapshot["namespace"], namespace)
        self.assertEqual(
            [call.args[0].split("?")[0] for call in kube.request.call_args_list],
            [
                "/apis/apps/v1/namespaces/helix-sandbox-eval/deployments",
                "/apis/apps/v1/namespaces/helix-sandbox-eval/replicasets",
            ],
        )

        kube.request.side_effect = None
        kube.request.return_value = {
            "apiVersion": "apps/v1",
            "kind": "DeploymentList",
            "items": [{"metadata": {
                "namespace": "helix-agent-eval",
                "name": "same-name",
                "uid": "deployment-uid",
            }}],
        }
        with self.assertRaisesRegex(ValueError, "Invalid selected evaluation workload data"):
            workloads.collect(kube, namespace)


if __name__ == "__main__":
    unittest.main()
