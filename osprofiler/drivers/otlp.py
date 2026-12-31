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

import atexit
from http import client
import logging
import os
import re
import socket
import time
import types
from urllib import parse as parser

from oslo_config import cfg
from oslo_serialization import jsonutils
from oslo_utils import importutils

from osprofiler import _utils as utils
from osprofiler.drivers import base
from osprofiler import exc

patcher = importutils.try_import("eventlet.patcher")

LOG = logging.getLogger(__name__)

# pf9: ids in a URL path, so that span names stay low cardinality
_ID_RE = re.compile(r"(?<=/)(?:[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
                    r"|[0-9a-f]{64}|[0-9a-f]{32}|\d+)(?=/|$)")

# pf9: bind addresses and placeholders that identify no particular instance
_UNSPECIFIED_HOSTS = frozenset(("0.0.0.0", "::", "127.0.0.1", "localhost"))


# pf9 start: nova-api patches eventlet and runs under uWSGI, which calls the
# application directly and never runs eventlet's loop. A green exporting thread
# would then run only while some request waits for I/O, so give the exporter a
# real thread and a real socket there.
def _is_green_uwsgi():
    return bool(importutils.try_import("uwsgi") and patcher
                and patcher.is_monkey_patched("thread"))


class _PlainSession:
    """The part of requests.Session the exporter uses, on a real socket."""

    def __init__(self):
        self.headers = {}

    def post(self, url, data, timeout, **kwargs):
        url = parser.urlparse(url)
        conn = client.HTTPConnection(url.hostname, url.port, timeout=timeout)
        conn._create_connection = patcher.original("socket").create_connection
        try:
            conn.request("POST", url.path, data, self.headers)
            response = conn.getresponse()
            text = response.read()
        finally:
            conn.close()
        return types.SimpleNamespace(
            ok=response.status < 400, status_code=response.status,
            reason=response.reason, text=text)

    def close(self):
        pass
# pf9 end


def _env_resource_attributes():
    """Parse OTEL_RESOURCE_ATTRIBUTES into a dict.

    The standard format is comma separated key=value pairs, with whitespace
    around either side ignored. A malformed pair is skipped rather than
    raising, because a typo in a unit file must not stop a service tracing.
    """
    raw = os.environ.get("OTEL_RESOURCE_ATTRIBUTES", "")
    out = {}
    for pair in raw.split(","):
        key, sep, value = pair.partition("=")
        key = key.strip()
        if sep and key:
            out[key] = value.strip()
    return out


def _flatten_value(value):
    """One span attribute value, or None to leave the attribute out.

    A list of strings stays a list, which is how the rbac.* attributes of
    PCD-10922 are already stored.
    """
    if value is None:
        return None
    if (isinstance(value, (list, tuple))
            and all(isinstance(v, str) for v in value)):
        return value
    if isinstance(value, (str, int, float, bool)):
        return value
    return jsonutils.dumps(value)


def _flatten_namespace_tags(info, skip):
    """Flatten dict-valued namespaces in info into dotted-key tags.

    info["rbac"]["decision"] becomes tags["rbac.decision"], and one further
    level is flattened too, so info["rbac"]["scope"]["project_id"] becomes
    tags["rbac.scope.project_id"]. Namespaces in skip and non-dict values are
    ignored, so this stays generic across any future instrumentation without
    further driver edits.
    """
    tags = {}
    for key, value in info.items():
        if key in skip or not isinstance(value, dict):
            continue
        for subkey, subvalue in value.items():
            tag_key = "{}.{}".format(key, subkey)
            if isinstance(subvalue, dict):
                for subsubkey, subsubvalue in subvalue.items():
                    flat = _flatten_value(subsubvalue)
                    if flat is not None:
                        tags["{}.{}".format(tag_key, subsubkey)] = flat
            else:
                flat = _flatten_value(subvalue)
                if flat is not None:
                    tags[tag_key] = flat
    return tags


class OTLP(base.Driver):
    def __init__(self, connection_str, project=None, service=None, host=None,
                 conf=cfg.CONF, **kwargs):
        """OTLP driver using OTLP exporters."""

        super().__init__(connection_str, project=project,
                         service=service, host=host,
                         conf=conf, **kwargs)
        try:
            from opentelemetry.exporter.otlp.proto.http import trace_exporter
            from opentelemetry.sdk import resources
            from opentelemetry.sdk import trace as trace_sdk
            from opentelemetry.sdk.trace import export
            from opentelemetry import trace as trace_api

            self.trace_api = trace_api
        except ImportError:
            raise exc.CommandError(
                "To use OSProfiler with OTLP exporters, "
                "please install `opentelemetry-sdk` and "
                "opentelemetry-exporter-otlp libraries. "
                "To install with pip:\n `pip install opentelemetry-sdk "
                "opentelemetry-exporter-otlp`.")

        service_name = self._get_service_name(conf, project, service)
        # pf9 start: host.name tells instances apart, so keep service.name
        # stable and low cardinality and put identity here instead. Services
        # pass wildly different things for host: nova-compute and
        # cinder-volume pass their real host id, neutron passes its pod name,
        # but the API services pass their bind address and the schedulers and
        # conductors pass nothing, and neither identifies an instance. Fall
        # back to the hostname, which is the pod name under kubernetes and the
        # host's own name on a hypervisor, so every service reports something
        # useful without a per service config change.
        if not host or host in _UNSPECIFIED_HOSTS:
            host = socket.gethostname()
        # Merge the standard OTEL_RESOURCE_ATTRIBUTES so anything else we ever
        # want on a span's resource (host.ip on a hypervisor, a tier tag, a
        # rack) is a unit file or chart env change rather than another driver
        # edit and image rebuild. Explicit attributes win, so service.name and
        # host.name cannot be spoofed away by the environment.
        #
        # Parsed here rather than via Resource.create(), deliberately.
        # Resource.create runs its detectors in a ThreadPoolExecutor with a
        # 5 s per detector timeout and swallows failures with a log warning,
        # so the env var silently does not apply when a detector is slow or
        # unhappy. That is a poor trade at service start up inside eventlet,
        # and it was observed dropping attributes under load.
        attributes = dict(_env_resource_attributes())
        attributes.update({"service.name": service_name, "host.name": host})
        resource = resources.Resource(attributes=attributes)
        # pf9 end

        # pf9 start: OTLP over HTTP through the standard batch processor. The
        # gRPC exporter blocks the whole eventlet hub while a collector hangs,
        # HTTP blocks only the exporting greenthread. 4317 is the gRPC port,
        # which deployed configuration still names, so use its HTTP sibling.
        url = parser.urlparse(connection_str)
        port = 4318 if url.port in (None, 4317) else url.port
        self.endpoint = "http://{}:{}{}/v1/traces".format(
            url.hostname or "localhost", port, url.path.rstrip("/"))

        # The exporting thread must not log: with real threads (below) it would
        # share eventlet's logging locks, which work within one thread only.
        # It leaves its error here for _report() instead.
        self._export_error = None
        self._next_report = 0
        for module in (export, trace_exporter):
            logging.getLogger(module.__name__).disabled = True

        class Exporter(trace_exporter.OTLPSpanExporter):
            def export(exporter, spans):
                try:
                    result = super().export(spans)
                    if result is not export.SpanExportResult.SUCCESS:
                        self._export_error = "refused by the collector"
                except Exception as ex:
                    result = export.SpanExportResult.FAILURE
                    self._export_error = type(ex).__name__
                return result

        def make_provider():
            # string attributes are capped at 4 KB. Our atexit handler flushes
            # for 2 s, the SDK's would wait for a dead collector's retries.
            return trace_sdk.TracerProvider(
                resource=resource, shutdown_on_exit=False,
                span_limits=trace_sdk.SpanLimits(max_attribute_length=4096))

        self._make_provider = make_provider
        session = None
        if _is_green_uwsgi():
            export.threading = patcher.original("threading")
            session = _PlainSession()
        self._make_processor = lambda: export.BatchSpanProcessor(
            Exporter(endpoint=self.endpoint, timeout=2, session=session),
            # Encoding a batch blocks an eventlet service, so keep it well
            # under the default of 512 spans.
            max_export_batch_size=128)
        self._pid = None
        self.processor = None
        atexit.register(self._flush)
        # pf9 end

        # pf9 start: keyed by trace_id (not a LIFO stack) so concurrent
        # non-nested requests sharing this singleton driver cannot pop
        # each other's spans
        self.spans = {}
        # pf9 end

    # pf9 start: a batch processor's worker thread does not survive a fork, and
    # under eventlet it belongs to the event loop of the process that made it,
    # so each process builds its own on its first span
    def _get_tracer(self):
        if self._pid != os.getpid():
            provider = self._make_provider()
            self.tracer = provider.get_tracer(__name__)
            self._pid = os.getpid()
            self.spans = {}
            # last, because starting its thread can switch greenthreads
            self.processor = self._make_processor()
            provider.add_span_processor(self.processor)
        return self.tracer

    def _report(self):
        """Log a failing collector, once a minute."""
        now = time.monotonic()
        if self._export_error and now >= self._next_report:
            self._next_report = now + 60
            LOG.warning("OTLP export to %s failed, spans are being lost: %s",
                        self.endpoint, self._export_error)
            self._export_error = None

    def _flush(self):
        if self.processor and self._pid == os.getpid():
            self.processor.force_flush(2000)
    # pf9 end

    def _get_service_name(self, conf, project, service):
        prefix = conf.profiler_otlp.service_name_prefix
        if prefix:
            return "{}-{}-{}".format(prefix, project, service)
        return "{}-{}".format(project, service)

    @classmethod
    def get_name(cls):
        return "otlp"

    def _kind(self, name):
        if "wsgi" in name:
            return self.trace_api.SpanKind.SERVER
        # pf9: automatic RPC spans, see osprofiler/rpc.py
        elif name == "rpc.send-start":
            return self.trace_api.SpanKind.PRODUCER
        elif name == "rpc.receive-start":
            return self.trace_api.SpanKind.CONSUMER
        elif ("db" in name or "http" in name or "api" in name):
            return self.trace_api.SpanKind.CLIENT
        return self.trace_api.SpanKind.INTERNAL

    def _name(self, payload):
        info = payload["info"]
        if info.get("request"):
            return "{} {}".format(
                info["request"]["method"],
                _ID_RE.sub("{id}", info["request"]["path"]))
        elif info.get("db"):
            return "SQL_{}".format(
                info["db"]["statement"].split(' ', 1)[0].upper())
        elif info.get("requests"):
            return "{} {}".format(
                info["requests"]["method"], info["requests"]["hostname"])
        elif info.get("rpc"):
            return "{} {}".format(payload["name"][:-len("-start")],
                                  info["rpc"]["method"])
        return payload["name"][:-len("-start")]

    def notify(self, payload):
        self._report()
        if payload["name"].endswith("start"):
            # pf9: Detect root span
            if payload["base_id"] == payload["parent_id"]:
                ctx = None
            else:
                parent = self.trace_api.SpanContext(
                    trace_id=utils.uuid_to_int128(payload["base_id"]),
                    span_id=utils.shorten_id(payload["parent_id"]),
                    is_remote=False,
                    trace_flags=self.trace_api.TraceFlags(
                        self.trace_api.TraceFlags.SAMPLED))
                ctx = self.trace_api.set_span_in_context(
                    self.trace_api.NonRecordingSpan(parent))
            # pf9 end

            span = self._get_tracer().start_span(
                name=self._name(payload),
                kind=self._kind(payload['name']),
                attributes=self.create_span_tags(payload),
                context=ctx,
                start_time=(time.time_ns() - int(payload["ago"] * 1e9)
                            if payload.get("ago") else None))

            span._context = self.trace_api.SpanContext(
                trace_id=utils.uuid_to_int128(payload["base_id"]),
                span_id=utils.shorten_id(payload["trace_id"]),
                is_remote=span.context.is_remote,
                trace_flags=span.context.trace_flags,
                trace_state=span.context.trace_state)

            self.spans[payload["trace_id"]] = span
        else:
            # pf9 start: stop without a matching start must never raise
            # into the traced service's request path
            span = self.spans.pop(payload["trace_id"], None)
            if span is None:
                LOG.warning(
                    "No matching start span for trace_id %s, dropping "
                    "stop payload", payload["trace_id"])
                return
            # pf9 end

            # Store result of db call and function call
            for call in ("db", "function"):
                # pf9: a failed query has no result, and raising here would
                # replace the database error the service has to see
                result = payload["info"].get(call, {}).get("result")
                if result:
                    span.set_attribute("result", utils.redact(result, 4096))
            # Store result of requests
            if payload["info"].get("requests"):
                span.set_attribute(
                    "status_code", payload["info"]["requests"]["status_code"])
            # pf9 start: a policy decision (or other data) is only known at
            # stop time, so merge any remaining namespaces here too
            stop_tags = _flatten_namespace_tags(
                payload["info"],
                skip=("db", "function", "requests", "etype", "message",
                      "host"))
            for tag_key, tag_value in stop_tags.items():
                span.set_attribute(tag_key, tag_value)
            # pf9 end
            # pf9 start: Set span status and error info
            info = payload["info"]
            code = info.get("http", {}).get("status_code", 0)
            if info.get("etype") or code >= 500:
                # status description has no SDK limit
                msg = utils.redact(str(info.get("message") or (
                    "HTTP %s" % code if code else info["etype"])), 4096)
                span.set_attribute("error", True)
                span.set_status(self.trace_api.Status(
                    self.trace_api.StatusCode.ERROR, msg))
                span.add_event("log", {
                    "error.kind": info.get("etype") or "http",
                    "message": msg})
            else:
                span.set_status(self.trace_api.Status(
                    self.trace_api.StatusCode.OK))
            # pf9 end
            span.end()

    def get_report(self, base_id):
        return self._parse_results()

    def list_traces(self, fields=None):
        return []

    def list_error_traces(self):
        return []

    def create_span_tags(self, payload):
        """Create tags an OpenTracing compatible span.

        :param info: Information from OSProfiler trace.
        :returns tags: A dictionary contains standard tags
                       from OpenTracing sematic conventions,
                       and some other custom tags related to http, db calls.
        """
        tags = {}
        info = payload["info"]
        # pf9: on every span, so a sampler can decide before the root arrives
        tags.update(payload.get("tags") or {})

        if info.get("db"):
            # DB calls
            tags["db.statement"] = info["db"]["statement"]
            if info["db"].get("params") is not None:
                tags["db.params"] = utils.redact(
                    jsonutils.dumps(info["db"]["params"]), 4096)
        elif info.get("request"):
            # WSGI call
            tags["http.path"] = info["request"]["path"]
            tags["http.query"] = utils.redact(info["request"]["query"], 4096)
            tags["http.method"] = info["request"]["method"]
            tags["http.scheme"] = info["request"]["scheme"]
        elif info.get("requests"):
            # requests call
            tags["http.path"] = info["requests"]["path"]
            tags["http.query"] = utils.redact(info["requests"]["query"], 4096)
            tags["http.method"] = info["requests"]["method"]
            tags["http.scheme"] = info["requests"]["scheme"]
            tags["http.hostname"] = info["requests"]["hostname"]
            tags["http.port"] = info["requests"]["port"]
        elif info.get("function"):
            # RPC, function calls
            if "args" in info["function"]:
                tags["args"] = utils.redact(info["function"]["args"], 4096)
            if "kwargs" in info["function"]:
                tags["kwargs"] = utils.redact(info["function"]["kwargs"], 4096)
            tags["name"] = info["function"]["name"]
        # pf9 start: every other namespace (rbac, rpc, ...) as <ns>.<key>
        tags.update(_flatten_namespace_tags(info, skip=(
            "host", "db", "request", "requests", "function")))
        # pf9 end

        return tags
