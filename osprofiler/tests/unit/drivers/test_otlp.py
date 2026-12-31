# All Rights Reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.

from http import server
import socket
import time
import threading
from unittest import mock

from oslo_config import cfg

from osprofiler.drivers import otlp
from osprofiler import opts
from osprofiler.tests import test


class OTLPTestCase(test.TestCase):

    def setUp(self):
        super().setUp()

        opts.set_defaults(cfg.CONF)
        # no exporter thread and no network in these tests
        patch = mock.patch("opentelemetry.sdk.trace.export.BatchSpanProcessor")
        patch.start()
        self.addCleanup(patch.stop)

        self.payload_start = {
            "name": "api-start",
            "base_id": "4e3e0ec6-2938-40b1-8504-09eb1d4b0dee",
            "trace_id": "1c089ea8-28fe-4f3d-8c00-f6daa2bc32f1",
            "parent_id": "e2715537-3d1c-4f0c-b3af-87355dc5fc5b",
            "timestamp": "2018-05-03T04:31:51.781381",
            "info": {
                "host": "test"
            }
        }

        self.payload_stop = {
            "name": "api-stop",
            "base_id": "4e3e0ec6-2938-40b1-8504-09eb1d4b0dee",
            "trace_id": "1c089ea8-28fe-4f3d-8c00-f6daa2bc32f1",
            "parent_id": "e2715537-3d1c-4f0c-b3af-87355dc5fc5b",
            "timestamp": "2018-05-03T04:31:51.781381",
            "info": {
                "host": "test",
                "function": {
                    "result": 1
                }
            }
        }

        self.driver = otlp.OTLP(
            "otlp://127.0.0.1:6831",
            project="nova", service="api",
            conf=cfg.CONF)

    @staticmethod
    def _provider(**kwargs):
        return otlp.OTLP("otlp://127.0.0.1:6831", project="nova",
                         conf=cfg.CONF, **kwargs)._make_provider()

    def test_notify_start(self):
        self.driver.notify(self.payload_start)
        self.assertEqual(1, len(self.driver.spans))
        self.assertIn(self.payload_start["trace_id"], self.driver.spans)

    def test_notify_stop(self):
        mock_end = mock.MagicMock()
        self.driver.notify(self.payload_start)
        self.driver.spans[self.payload_start["trace_id"]].end = mock_end
        self.driver.notify(self.payload_stop)
        mock_end.assert_called_once()

    def test_notify_stop_without_start_does_not_raise(self):
        self.driver.notify(self.payload_stop)
        self.assertEqual(0, len(self.driver.spans))

    def test_notify_pairs_interleaved_spans_by_trace_id(self):
        payload_start_a = dict(self.payload_start, trace_id="trace-a")
        payload_start_b = dict(self.payload_start, trace_id="trace-b")
        payload_stop_a = dict(self.payload_stop, trace_id="trace-a")
        payload_stop_b = dict(self.payload_stop, trace_id="trace-b")

        self.driver.notify(payload_start_a)
        self.driver.notify(payload_start_b)

        end_a = mock.MagicMock()
        end_b = mock.MagicMock()
        self.driver.spans["trace-a"].end = end_a
        self.driver.spans["trace-b"].end = end_b

        self.driver.notify(payload_stop_a)
        end_a.assert_called_once()
        end_b.assert_not_called()

        self.driver.notify(payload_stop_b)
        end_b.assert_called_once()

    def test_name_start_suffix_truncation(self):
        payload = {"name": "rbac.filter-start", "info": {}}
        self.assertEqual("rbac.filter", self.driver._name(payload))

    def test_create_span_tags_generic_passthrough(self):
        payload = {
            "info": {
                "host": "test",
                "rbac": {
                    "decision": "deny",
                    "count": 3,
                    "context": {"project_id": "p1"},
                },
            }
        }
        tags = self.driver.create_span_tags(payload)
        self.assertEqual("deny", tags["rbac.decision"])
        self.assertEqual(3, tags["rbac.count"])
        self.assertNotIn("host", tags)
        # a nested dict is flattened one level further, not JSON dumped
        self.assertEqual("p1", tags["rbac.context.project_id"])
        self.assertNotIn("rbac.context", tags)

    def test_create_span_tags_redacts_secrets(self):
        # the nova create-server kwargs that reached OpenObserve in the demo
        from osprofiler import notifier
        from osprofiler import profiler
        payloads = []
        notifier.set(payloads.append)
        self.addCleanup(notifier.set, notifier._noop_notifier)
        self.addCleanup(profiler.clean)

        @profiler.trace("rpc")
        def build_and_run_instance(ctxt, instance, **kw):
            pass
        profiler.init("key")
        build_and_run_instance(
            "ctx", "inst", admin_password="S3cr3t'pw", injected_files=[],
            block_device_mapping=[{"connection_info": {
                "auth_password": "chap-pw", "auth_username": "u"}}],
            filter_properties={"extra": {"Token": "gAAAAtok",
                                         "adminPass": 'a"b'}},
            transport_url="rabbit://nova:rabbit-pw@h:5672/",
            node="n1", secret_uuid=None)
        tags = self.driver.create_span_tags(payloads[0])
        for secret in ("S3cr3t", "chap-pw", "gAAAAtok", 'a"b', "rabbit-pw",
                       "'pw"):
            self.assertNotIn(secret, tags["kwargs"])
        for kept in ("'auth_username': 'u'", "'node': 'n1'",
                     "'injected_files': []", "rabbit://nova:***@h:5672/"):
            self.assertIn(kept, tags["kwargs"])
        self.assertEqual("('ctx', 'inst')", tags["args"])
        # a secret cut by the 4 KB attribute cap is still masked
        from osprofiler import _utils
        cut = _utils.redact("x" * 4080 + "'password': 'abcdefghijkl'", 4096)
        self.assertTrue(cut.endswith("x'password': '***'"), cut[-30:])

    def test_create_span_tags_skips_non_dict_namespaces(self):
        payload = {"info": {"host": "test", "flag": True}}
        tags = self.driver.create_span_tags(payload)
        self.assertEqual({}, tags)

    def test_notify_stop_merges_extra_namespace_attributes(self):
        self.driver.notify(self.payload_start)
        span = self.driver.spans[self.payload_start["trace_id"]]
        span.end = mock.MagicMock()

        payload_stop = dict(self.payload_stop)
        payload_stop["info"] = dict(self.payload_stop["info"])
        payload_stop["info"]["rbac"] = {"decision": "deny"}

        self.driver.notify(payload_stop)
        self.assertEqual("deny", span.attributes["rbac.decision"])

    @mock.patch("osprofiler.drivers.otlp.socket.gethostname")
    def test_host_name_falls_back_to_hostname(self, gethostname):
        """Identity belongs in host.name, not in service.name.

        nova-compute and cinder-volume pass a real host id and neutron passes
        its pod name, but the API services pass their bind address and the
        schedulers pass nothing, neither of which identifies an instance.
        """
        gethostname.return_value = "nova-api-osapi-7f8755db8-4zvsj"
        for passed in (None, "", "0.0.0.0", "::", "localhost"):
            attrs = self._provider(
                service="osapi_compute", host=passed).resource.attributes
            self.assertEqual("nova-api-osapi-7f8755db8-4zvsj",
                             attrs["host.name"], "host=%r" % (passed,))
            # service.name must stay stable, identity does not belong in it
            self.assertEqual("nova-osapi_compute", attrs["service.name"])

    def test_host_name_keeps_a_real_host(self):
        attrs = self._provider(
            service="nova-compute",
            host="564a27a7-4d98-45ef-8105-2b50b1715361").resource.attributes
        self.assertEqual("564a27a7-4d98-45ef-8105-2b50b1715361",
                         attrs["host.name"])

    @mock.patch.dict("os.environ",
                     {"OTEL_RESOURCE_ATTRIBUTES": "host.ip=10.10.8.157"})
    def test_resource_merges_otel_resource_attributes(self):
        """OTEL_RESOURCE_ATTRIBUTES is merged into the resource.

        This is what lets a hypervisor add host.ip from its unit file without
        another driver change, and explicit attributes must still win.
        """
        attrs = self._provider(
            service="nova-compute", host="hv-uuid").resource.attributes
        self.assertEqual("10.10.8.157", attrs["host.ip"])
        self.assertEqual("hv-uuid", attrs["host.name"])
        self.assertEqual("nova-nova-compute", attrs["service.name"])

    @mock.patch.dict("os.environ",
                     {"OTEL_RESOURCE_ATTRIBUTES": "host.name=spoofed"})
    def test_env_cannot_override_explicit_attributes(self):
        attrs = self._provider(
            service="nova-compute", host="hv-uuid").resource.attributes
        self.assertEqual("hv-uuid", attrs["host.name"])

    def test_service_name_default(self):
        self.assertEqual("pr1-svc1", self.driver._get_service_name(
            cfg.CONF, "pr1", "svc1"))

    def test_service_name_prefix(self):
        cfg.CONF.set_default(
            "service_name_prefix", "prx1", "profiler_otlp")
        self.assertEqual("prx1-pr1-svc1", self.driver._get_service_name(
            cfg.CONF, "pr1", "svc1"))

    def test_notify_stop_truncates_error_message(self):
        self.driver.notify(self.payload_start)
        span = mock.MagicMock()
        self.driver.spans[self.payload_start["trace_id"]] = span
        self.payload_stop["info"] = {"etype": "E", "message": "m" * 10000}
        self.driver.notify(self.payload_stop)
        status = span.set_status.call_args[0][0]
        self.assertEqual(4096, len(status.description))
        event = span.add_event.call_args[0][1]
        self.assertEqual(4096, len(event["message"]))

    def test_span_reported_afterwards_gets_its_real_start(self):
        before = time.time_ns()
        self.payload_start["ago"] = 2.5
        self.driver.notify(self.payload_start)
        span = self.driver.spans[self.payload_start["trace_id"]]
        self.assertLess(abs(before - span.start_time - 2.5e9), 1e9)
        self.payload_stop["info"] = {"sql": {"count": 3, "total_ms": 1.5}}
        self.driver.notify(self.payload_stop)
        self.assertEqual(3, span.attributes["sql.count"])
        self.assertEqual(1.5, span.attributes["sql.total_ms"])

    def test_driver_resource_host_name_and_attribute_limit(self):
        provider = self._provider(
            service="compute", host="hv1")
        self.assertEqual("hv1", provider.resource.attributes["host.name"])
        span = provider.get_tracer(__name__).start_span(
            "s", attributes={"db.statement": "x" * 10000})
        self.assertEqual(4096, len(span.attributes["db.statement"]))
        span.add_event("log", {"message": "x" * 10000})
        self.assertEqual(4096, len(span.events[0].attributes["message"]))

        # with no host passed, host.name now falls back to the hostname rather
        # than being omitted, so a scheduler or conductor span still says which
        # instance emitted it
        provider = self._provider(
            service="compute")
        self.assertEqual(socket.gethostname(),
                         provider.resource.attributes["host.name"])

    def test_process_tags(self):
        # Need to be implemented.
        pass

    def test_create_span_tags_rbac(self):
        payload = {"info": {"rbac": {"rule": "os_compute_api:servers:index",
                                     "roles": ["member", "reader"],
                                     "shadow": False,
                                     "domain_id": None}}}
        self.assertEqual({"rbac.rule": "os_compute_api:servers:index",
                          "rbac.roles": ["member", "reader"],
                          "rbac.shadow": False},
                         self.driver.create_span_tags(payload))

    def test_create_span_tags_rbac_with_function(self):
        payload = {"info": {"function": {"name": "f"},
                            "rbac": {"rule": "os_compute_api:servers:index"}}}
        self.assertEqual({"name": "f",
                          "rbac.rule": "os_compute_api:servers:index"},
                         self.driver.create_span_tags(payload))

    def test_notify_stop_sets_rbac_decision(self):
        self.driver.notify(self.payload_start)
        span = self.driver.spans[self.payload_start["trace_id"]]
        self.driver.notify(dict(self.payload_stop,
                                info={"rbac": {"decision": "deny"}}))
        self.assertEqual("deny", span.attributes["rbac.decision"])

    def test_endpoint(self):
        for url, endpoint in (
                ("otlp://c:4317", "http://c:4318/v1/traces"),
                ("otlp://c", "http://c:4318/v1/traces"),
                ("otlp://c:4318/", "http://c:4318/v1/traces"),
                ("otlp://localhost:8158/otlp",
                 "http://localhost:8158/otlp/v1/traces")):
            self.assertEqual(endpoint, otlp.OTLP(
                url, project="p", service="s", conf=cfg.CONF).endpoint)

    def test_names_hold_no_ids(self):
        vm = "0c2d2a3e-94f6-4d35-a5f2-0a2f5bd5f0f1"
        for path, name in (
                ("/v2.1/%s/servers/%s/action" % ("a" * 32, vm),
                 "/v2.1/{id}/servers/{id}/action"),
                ("/v2.1/servers", "/v2.1/servers"),
                ("/v2/os-agents/42", "/v2/os-agents/{id}")):
            self.assertEqual("POST " + name, self.driver._name({
                "name": "wsgi-start",
                "info": {"request": {"method": "POST", "path": path}}}))

    def _stopped(self, info):
        self.driver.notify(self.payload_start)
        span = self.driver.spans[self.payload_start["trace_id"]]
        self.driver.notify(dict(self.payload_stop, info=info))
        return span

    def test_server_error_response_fails_the_span(self):
        for code, status in ((500, "ERROR"), (404, "OK"), (200, "OK")):
            span = self._stopped({"http": {"status_code": code}})
            self.assertEqual(status, span.status.status_code.name)
            self.assertEqual(code, span.attributes["http.status_code"])

    def test_error_without_a_message(self):
        span = self._stopped({"etype": "TimeoutError", "message": ""})
        self.assertEqual("TimeoutError", span.status.description)

    def test_failed_query_has_no_result(self):
        span = self._stopped({"etype": "E", "message": "gone", "db": {
            "original_exception": "gone"}})
        self.assertEqual("gone", span.status.description)

    def test_secrets_in_queries_are_masked(self):
        tags = self.driver.create_span_tags({"info": {"db": {
            "statement": "s", "params": {"password_hash": "hunter2"}}}})
        self.assertNotIn("hunter2", tags["db.params"])
        for key in ("request", "requests"):
            tags = self.driver.create_span_tags({"info": {key: {
                "path": "/", "query": "token=hunter2&limit=1", "method": "GET",
                "scheme": "http", "hostname": "h", "port": 1}}})
            self.assertNotIn("hunter2", tags["http.query"])

    def test_tags_are_on_every_span(self):
        self.payload_start["tags"] = {"osprofiler.mode": "auto"}
        self.driver.notify(self.payload_start)
        span = self.driver.spans[self.payload_start["trace_id"]]
        self.assertEqual("auto", span.attributes["osprofiler.mode"])

    def test_failing_collector_is_reported_once_a_minute(self):
        self.driver._export_error = "ReadTimeout"
        with mock.patch.object(otlp.LOG, "warning") as warning:
            for _ in range(3):
                self.driver.notify(self.payload_start)
                self.driver._export_error = "ReadTimeout"
            self.assertEqual(1, warning.call_count)
            self.driver._next_report = 0
            self.driver.notify(self.payload_start)
            self.assertEqual(2, warning.call_count)

    def test_plain_session_posts_like_requests(self):
        seen = []

        class Handler(server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                seen.append((self.path, self.headers["X-A"], body))
                self.send_response(503, "busy")
                self.end_headers()

            def log_message(self, *args):
                pass

        httpd = server.HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(httpd.server_close)
        thread = threading.Thread(target=httpd.handle_request)
        thread.start()
        session = otlp._PlainSession()
        session.headers["X-A"] = "1"
        response = session.post(
            url="http://127.0.0.1:%d/v1/traces" % httpd.server_port,
            data=b"abc", timeout=5, verify=True, cert=None)
        thread.join()
        self.assertEqual([("/v1/traces", "1", b"abc")], seen)
        self.assertEqual((False, 503, "busy"), (
            response.ok, response.status_code, response.reason))
