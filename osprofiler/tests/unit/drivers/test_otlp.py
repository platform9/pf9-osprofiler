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

import logging
import os
import socket
from unittest import mock

from opentelemetry.sdk import trace
from oslo_config import cfg

from osprofiler.drivers import otlp
from osprofiler import opts
from osprofiler.tests import test


class OTLPTestCase(test.TestCase):

    def setUp(self):
        super().setUp()

        opts.set_defaults(cfg.CONF)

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
        # a nested dict is flattened one level further rather than JSON
        # dumped, which is what e013127 shipped and the DU pods emit today
        self.assertEqual("p1", tags["rbac.context.project_id"])
        self.assertNotIn("rbac.context", tags)

    def test_create_span_tags_rbac_format_matches_shipped(self):
        """Regression lock on the rbac.* attribute format.

        This is e013127's expectation verbatim. The rbac-specific
        _flatten_rbac it shipped was replaced by the generic
        _flatten_namespace_tags, so this asserts the generic one produces
        byte-identical output: lists comma joined, None dropped entirely,
        nested dicts flattened with dots. If this fails, every rbac.* value
        already in OpenObserve changes shape.
        """
        payload = {
            "info": {
                "rbac": {
                    "decision": "allow",
                    "count": 1,
                    "shadow": False,
                    "roles": ["admin", "member"],
                    "scope": {"project_id": "p1", "domain_id": None},
                    "skip_me": None,
                }
            }
        }
        self.assertEqual({
            "rbac.decision": "allow",
            "rbac.count": 1,
            "rbac.shadow": False,
            "rbac.roles": "admin,member",
            "rbac.scope.project_id": "p1",
        }, self.driver.create_span_tags(payload))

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
    @mock.patch("opentelemetry.trace.set_tracer_provider")
    def test_host_name_falls_back_to_hostname(self, set_tp, gethostname):
        """Identity belongs in host.name, not in service.name.

        nova-compute and cinder-volume pass a real host id and neutron passes
        its pod name, but the API services pass their bind address and the
        schedulers pass nothing, neither of which identifies an instance.
        """
        gethostname.return_value = "nova-api-osapi-7f8755db8-4zvsj"
        for passed in (None, "", "0.0.0.0", "::", "localhost"):
            otlp.OTLP("otlp://127.0.0.1:6831", project="nova",
                      service="osapi_compute", host=passed, conf=cfg.CONF)
            attrs = set_tp.call_args[0][0].resource.attributes
            self.assertEqual("nova-api-osapi-7f8755db8-4zvsj",
                             attrs["host.name"], "host=%r" % (passed,))
            # service.name must stay stable, identity does not belong in it
            self.assertEqual("nova-osapi_compute", attrs["service.name"])

    @mock.patch("opentelemetry.trace.set_tracer_provider")
    def test_host_name_keeps_a_real_host(self, set_tp):
        otlp.OTLP("otlp://127.0.0.1:6831", project="nova",
                  service="nova-compute",
                  host="564a27a7-4d98-45ef-8105-2b50b1715361", conf=cfg.CONF)
        attrs = set_tp.call_args[0][0].resource.attributes
        self.assertEqual("564a27a7-4d98-45ef-8105-2b50b1715361",
                         attrs["host.name"])

    @mock.patch.dict("os.environ",
                     {"OTEL_RESOURCE_ATTRIBUTES": "host.ip=10.10.8.157"})
    @mock.patch("opentelemetry.trace.set_tracer_provider")
    def test_resource_merges_otel_resource_attributes(self, set_tp):
        """Resource.create merges OTEL_RESOURCE_ATTRIBUTES; Resource() does not.

        This is what lets a hypervisor add host.ip from its unit file without
        another driver change, and explicit attributes must still win.
        """
        otlp.OTLP("otlp://127.0.0.1:6831", project="nova",
                  service="nova-compute", host="hv-uuid", conf=cfg.CONF)
        attrs = set_tp.call_args[0][0].resource.attributes
        self.assertEqual("10.10.8.157", attrs["host.ip"])
        self.assertEqual("hv-uuid", attrs["host.name"])
        self.assertEqual("nova-nova-compute", attrs["service.name"])

    @mock.patch.dict("os.environ",
                     {"OTEL_RESOURCE_ATTRIBUTES": "host.name=spoofed"})
    @mock.patch("opentelemetry.trace.set_tracer_provider")
    def test_env_cannot_override_explicit_attributes(self, set_tp):
        otlp.OTLP("otlp://127.0.0.1:6831", project="nova",
                  service="nova-compute", host="hv-uuid", conf=cfg.CONF)
        attrs = set_tp.call_args[0][0].resource.attributes
        self.assertEqual("hv-uuid", attrs["host.name"])

    def test_service_name_default(self):
        self.assertEqual("pr1-svc1", self.driver._get_service_name(
            cfg.CONF, "pr1", "svc1"))

    def test_service_name_prefix(self):
        cfg.CONF.set_default(
            "service_name_prefix", "prx1", "profiler_otlp")
        self.assertEqual("prx1-pr1-svc1", self.driver._get_service_name(
            cfg.CONF, "pr1", "svc1"))

    def test_notify_stop_queues_span_instead_of_exporting(self):
        processor = otlp._NativeExportProcessor(mock.MagicMock())
        processor._pid = os.getpid()
        provider = trace.TracerProvider(shutdown_on_exit=False)
        provider.add_span_processor(processor)
        self.driver.tracer = provider.get_tracer(__name__)
        self.driver.notify(self.payload_start)
        self.driver.notify(self.payload_stop)
        self.assertEqual(1, len(processor._queue))
        processor._make_exporter.assert_not_called()

    def test_native_export_processor_drops_when_full(self):
        processor = otlp._NativeExportProcessor(mock.MagicMock(),
                                                max_queue=2)
        processor._pid = os.getpid()
        for _ in range(3):
            processor.on_end(mock.MagicMock())
        self.assertEqual(2, len(processor._queue))
        self.assertEqual(1, processor.dropped)

    def _exporter(self, span_bytes=10):
        exporter = mock.MagicMock()
        exporter._translate_data.side_effect = lambda batch: mock.Mock(
            batch=batch,
            ByteSize=mock.Mock(return_value=span_bytes * len(batch)))
        return exporter

    def _sent(self, exporter):
        return [c.kwargs["request"].batch
                for c in exporter._client.Export.call_args_list]

    def test_native_export_processor_exports_from_worker(self):
        exporter = self._exporter()
        processor = otlp._NativeExportProcessor(lambda: exporter,
                                                interval=0.01)
        spans = [mock.MagicMock() for _ in range(3)]
        for span in spans:
            processor.on_end(span)
        self.assertTrue(processor.force_flush(2000))
        processor.shutdown()
        self.assertEqual([spans], self._sent(exporter))
        exporter.export.assert_not_called()
        self.assertEqual(3, processor.exported)

    def test_native_export_processor_caps_batch_count(self):
        exporter = self._exporter()
        processor = otlp._NativeExportProcessor(lambda: exporter,
                                                batch_size=4, interval=0.01)
        for span in range(10):
            processor.on_end(span)
        self.assertTrue(processor.force_flush(2000))
        processor.shutdown()
        sent = self._sent(exporter)
        self.assertEqual(list(range(10)), sum(sent, []))
        self.assertTrue(all(len(batch) <= 4 for batch in sent))

    def test_native_export_processor_splits_batch_over_max_bytes(self):
        exporter = self._exporter(span_bytes=300)
        processor = otlp._NativeExportProcessor(mock.Mock(), max_bytes=1000)
        processor._send(exporter, list(range(8)))
        self.assertEqual([[0, 1], [2, 3], [4, 5], [6, 7]],
                         self._sent(exporter))

    def test_native_export_processor_single_attempt_and_rebuild(self):
        exporters = [self._exporter(), self._exporter()]
        for exporter in exporters:
            exporter._client.Export.side_effect = RuntimeError("down")
        make = mock.Mock(side_effect=exporters)
        processor = otlp._NativeExportProcessor(
            make, batch_size=1, interval=0.001, rebuild_after=3)
        with mock.patch.object(otlp, "LOG") as log:
            for _ in range(4):
                processor.on_end(mock.MagicMock())
            deadline = otlp._time.monotonic() + 5
            while processor.failed < 4 and otlp._time.monotonic() < deadline:
                otlp._time.sleep(0.01)
            processor.shutdown()
            log.warning.assert_not_called()
        self.assertEqual(4, processor.failed)
        self.assertEqual(3, exporters[0]._client.Export.call_count)
        self.assertEqual(1, exporters[1]._client.Export.call_count)
        self.assertEqual(2, make.call_count)

    def test_native_export_processor_reports_from_on_end(self):
        processor = otlp._NativeExportProcessor(mock.MagicMock(),
                                                report_interval=60)
        processor._pid = os.getpid()
        processor._wake = mock.Mock()
        processor.failed = 5
        with mock.patch.object(otlp, "LOG") as log:
            processor.on_end(mock.MagicMock())
            processor.failed = 6
            processor.on_end(mock.MagicMock())
            self.assertEqual(1, log.warning.call_count)
            processor._next_report = 0
            processor.on_end(mock.MagicMock())
            self.assertEqual(2, log.warning.call_count)
            processor._next_report = 0
            processor.on_end(mock.MagicMock())
            self.assertEqual(2, log.warning.call_count)

    def test_native_export_processor_wakes_worker_past_batch_size(self):
        processor = otlp._NativeExportProcessor(mock.MagicMock(),
                                                batch_size=2)
        processor._pid = os.getpid()
        processor._wake = otlp._threading.Event()
        processor.on_end(mock.MagicMock())
        self.assertFalse(processor._wake.is_set())
        processor.on_end(mock.MagicMock())
        self.assertTrue(processor._wake.is_set())

    def test_native_export_processor_respawns_dead_worker(self):
        processor = otlp._NativeExportProcessor(mock.MagicMock())
        processor._pid = os.getpid()
        processor._wake = mock.Mock()
        processor._wake.wait.side_effect = RuntimeError("boom")
        self.assertRaises(RuntimeError, processor._run)
        self.assertIsNone(processor._pid)

    def test_native_export_processor_restarts_after_fork(self):
        processor = otlp._NativeExportProcessor(mock.MagicMock())
        processor._pid = -1
        processor._busy = processor._done = True
        processor._queue.append(mock.MagicMock())
        with mock.patch.object(otlp._threading, "Thread") as mock_thread:
            processor.on_end(mock.MagicMock())
        mock_thread.return_value.start.assert_called_once()
        self.assertEqual(os.getpid(), processor._pid)
        self.assertEqual(1, len(processor._queue))
        self.assertFalse(processor._busy)
        self.assertFalse(processor._done)

    def test_driver_silences_export_thread_loggers(self):
        for name in otlp._SILENCED_LOGGERS:
            self.assertTrue(logging.getLogger(name).disabled, name)
        from grpc import _observability
        self.assertIsInstance(_observability._plugin_lock,
                              type(otlp._threading.RLock()))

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

    @mock.patch("opentelemetry.trace.set_tracer_provider")
    def test_driver_resource_host_name_and_attribute_limit(self, set_tp):
        otlp.OTLP("otlp://127.0.0.1:6831", project="nova",
                  service="compute", host="hv1", conf=cfg.CONF)
        provider = set_tp.call_args[0][0]
        self.assertEqual("hv1", provider.resource.attributes["host.name"])
        span = provider.get_tracer(__name__).start_span(
            "s", attributes={"db.statement": "x" * 10000})
        self.assertEqual(4096, len(span.attributes["db.statement"]))
        span.add_event("log", {"message": "x" * 10000})
        self.assertEqual(4096, len(span.events[0].attributes["message"]))

        # with no host passed, host.name now falls back to the hostname rather
        # than being omitted, so a scheduler or conductor span still says which
        # instance emitted it
        otlp.OTLP("otlp://127.0.0.1:6831", project="nova",
                  service="compute", conf=cfg.CONF)
        provider = set_tp.call_args[0][0]
        self.assertEqual(socket.gethostname(),
                         provider.resource.attributes["host.name"])

    @mock.patch.dict("os.environ", {"GRPC_ENABLE_FORK_SUPPORT": "true"})
    @mock.patch("opentelemetry.trace.get_tracer_provider")
    def test_driver_skips_export_with_grpc_fork_support(self, get_tp):
        with mock.patch.object(otlp.LOG, "warning") as warn:
            otlp.OTLP("otlp://127.0.0.1:6831", project="nova",
                      service="api", conf=cfg.CONF)
        warn.assert_called_once()
        get_tp.return_value.add_span_processor.assert_not_called()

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
        span = self.driver.spans[0]
        span.set_attributes = mock.MagicMock()
        span.end = mock.MagicMock()
        self.driver.notify(dict(self.payload_stop,
                                info={"rbac": {"decision": "deny"}}))
        span.set_attributes.assert_called_once_with({"rbac.decision": "deny"})
