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

import collections
import logging
import os
import socket
import time
from urllib import parse as parser

from oslo_config import cfg
from oslo_serialization import jsonutils

from osprofiler import _utils as utils
from osprofiler.drivers import base
from osprofiler import exc

LOG = logging.getLogger(__name__)

# pf9: bind addresses and placeholders that identify no particular instance
_UNSPECIFIED_HOSTS = frozenset(("0.0.0.0", "::", "127.0.0.1", "localhost"))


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


# pf9 start: real OS thread even when eventlet has patched threading
try:
    from eventlet import patcher
    _threading = patcher.original("threading")
    _time = patcher.original("time")
except ImportError:
    import threading as _threading
    _time = time
# pf9 end


# pf9 start
# the export thread must never log, stdlib logging locks are green here
_SILENCED_LOGGERS = (
    "grpc._channel",
    "grpc._common",
    "grpc._cython.cygrpc",
    "opentelemetry.exporter.otlp.proto.common._internal",
    "opentelemetry.exporter.otlp.proto.grpc.exporter",
    "opentelemetry.util.re",
)


class _NativeExportProcessor(object):
    """Queue spans and export them from one native thread per process.

    on_end is a bounded deque append, so a slow or hung collector never
    blocks the traced greenthread or the eventlet hub. The worker and its
    exporter start lazily per pid, so forked workers (oslo.service
    ProcessLauncher resets the hub in each child) get their own.
    Queued spans are lost when a ProcessLauncher child exits via os._exit.
    """

    def __init__(self, make_exporter, max_queue=2048, batch_size=128,
                 max_bytes=1 << 20, interval=0.2, rebuild_after=3,
                 report_interval=60):
        self._make_exporter = make_exporter
        self._max_queue = max_queue
        self._batch_size = batch_size
        self._max_bytes = max_bytes
        self._interval = interval
        self._rebuild_after = rebuild_after
        self._report_interval = report_interval
        self._queue = collections.deque()
        self._pid = None
        self._wake = None
        self._busy = False
        self._done = False
        self.exported = self.failed = self.dropped = 0
        self._reported = (0, 0)
        self._next_report = 0

    def on_start(self, span, parent_context=None):
        pass

    def _on_ending(self, span):
        # opentelemetry-sdk 1.44 added this hook and calls it unconditionally
        # on every processor from Span.end(). Declared explicitly rather than
        # inherited from sdk.trace.SpanProcessor, because this class is defined
        # at import time and osprofiler must still import with no opentelemetry
        # installed. Not needed on 1.30 or 1.33, which is what the hosts and
        # the DU images run today, so this is purely forward compatibility.
        pass

    def on_end(self, span):
        if self._pid != os.getpid():
            self._pid = os.getpid()
            self._queue.clear()
            self._busy = self._done = False
            self.exported = self.failed = self.dropped = 0
            self._reported = (0, 0)
            self._wake = _threading.Event()
            _threading.Thread(target=self._run, daemon=True,
                              name="osprofiler-otlp-export").start()
        if len(self._queue) >= self._max_queue:
            self.dropped += 1
        else:
            self._queue.append(span)
            if (len(self._queue) >= self._batch_size and
                    not self._wake.is_set()):
                self._wake.set()
        self._report()

    def _report(self):
        # greenthread side, warns at most once per interval on new losses
        now = _time.monotonic()
        if now < self._next_report:
            return
        self._next_report = now + self._report_interval
        if (self.failed, self.dropped) != self._reported:
            self._reported = (self.failed, self.dropped)
            LOG.warning("OTLP export: %d spans exported, %d failed, "
                        "%d dropped", self.exported, self.failed,
                        self.dropped)

    def _run(self):
        # no LOG calls in here, failures are counted and _report logs them
        exporter = None
        failures = 0
        try:
            while not self._done:
                self._wake.wait(self._interval)
                self._wake.clear()
                while self._queue:
                    self._busy = True
                    batch = [self._queue.popleft() for _ in
                             range(min(self._batch_size, len(self._queue)))]
                    try:
                        if exporter is None:
                            exporter = self._make_exporter()
                        self._send(exporter, batch)
                        self.exported += len(batch)
                        failures = 0
                    except BaseException:
                        self.failed += len(batch)
                        failures += 1
                        # a channel that saw the collector restart can wedge
                        if failures % self._rebuild_after == 0:
                            exporter = None
                        break
                    finally:
                        self._busy = False
                if failures:
                    # back off, a dead collector fails fast
                    _time.sleep(self._interval * 2 ** min(failures, 5))
        finally:
            # let the next on_end start a fresh worker if this one died
            if not self._done:
                self._pid = None

    def _send(self, exporter, batch):
        request = exporter._translate_data(batch)
        if len(batch) > 1 and request.ByteSize() > self._max_bytes:
            half = len(batch) // 2
            self._send(exporter, batch[:half])
            self._send(exporter, batch[half:])
            return
        # one bounded attempt, the exporter's _export retries for about 63 s
        exporter._client.Export(request=request, metadata=exporter._headers,
                                timeout=exporter._timeout)

    def force_flush(self, timeout_millis=30000):
        if self._pid != os.getpid():
            return True
        self._wake.set()
        deadline = time.monotonic() + timeout_millis / 1000.0
        while (self._queue or self._busy) and time.monotonic() < deadline:
            time.sleep(0.05)
        return not (self._queue or self._busy)

    def shutdown(self):
        self.force_flush(2000)
        self._done = True
        if self._wake is not None:
            self._wake.set()
# pf9 end


def _flatten_value(value):
    """One span attribute value, in the shape the rbac consumers expect.

    Lists join with commas rather than becoming a JSON array, and None is
    dropped rather than becoming the string "null". That is the formatting
    the dynamic-roles work (e013127) shipped and that the running DU pods
    already emit, so keeping it means no rbac.* value in OpenObserve changes
    shape when this generic flattener replaces the rbac-specific one.
    """
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        return ",".join(str(v) for v in value)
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

    This supersedes the rbac-specific _flatten_rbac from e013127: same hook
    position in create_span_tags, same output for an rbac payload, but it
    covers every namespace instead of just that one.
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
            from opentelemetry import trace as trace_api
            # pf9 start: Use gRPC exporter, exported off the eventlet hub
            from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter  # noqa
            from opentelemetry.sdk.resources import Resource
            from opentelemetry.sdk.trace import SpanLimits
            from opentelemetry.sdk.trace import TracerProvider
            # pf9 end
            # pf9 start: import and silence here, never in the export thread
            from grpc import _channel  # noqa
            from grpc import _observability
            for name in _SILENCED_LOGGERS:
                logging.getLogger(name).disabled = True
            # native lock so other grpc users can share this process
            _observability._plugin_lock = _threading.RLock()
            # pf9 end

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
        self.resource_attributes = attributes
        resource = Resource(attributes=attributes)
        # pf9 end

        # pf9 start: gRPC endpoint format host:port
        parsed_url = parser.urlparse(connection_str)
        endpoint = "{}:{}".format(
            parsed_url.hostname or "localhost",
            parsed_url.port or 4317)
        # pf9 end

        # pf9 start: cap span and event string attributes at 4 KB
        self.trace_api.set_tracer_provider(TracerProvider(
            resource=resource,
            span_limits=SpanLimits(max_attribute_length=4096)))
        # pf9 end
        self.tracer = self.trace_api.get_tracer(__name__)

        # pf9 start: Use gRPC exporter from a native export thread
        self.processor = _NativeExportProcessor(
            lambda: OTLPSpanExporter(endpoint=endpoint, insecure=True,
                                     timeout=2))
        if os.environ.get("GRPC_ENABLE_FORK_SUPPORT", "").lower() in (
                "1", "true", "yes"):
            # gRPC fork support hangs forked children
            LOG.warning("GRPC_ENABLE_FORK_SUPPORT is set, OTLP export "
                        "disabled")
        else:
            self.trace_api.get_tracer_provider().add_span_processor(
                self.processor)
        # pf9 end

        # pf9 start: keyed by trace_id (not a LIFO stack) so concurrent
        # non-nested requests sharing this singleton driver cannot pop
        # each other's spans
        self.spans = {}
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
        elif ("db" in name or "http" in name or "api" in name):
            return self.trace_api.SpanKind.CLIENT
        return self.trace_api.SpanKind.INTERNAL

    def _name(self, payload):
        info = payload["info"]
        if info.get("request"):
            return "WSGI_{}_{}".format(
                info["request"]["method"], info["request"]["path"])
        elif info.get("db"):
            return "SQL_{}".format(
                info["db"]["statement"].split(' ', 1)[0].upper())
        elif info.get("requests"):
            return "REQUESTS_{}_{}".format(
                info["requests"]["method"], info["requests"]["hostname"])
        return payload["name"][:-len("-start")]

    def notify(self, payload):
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

            span = self.tracer.start_span(
                name=self._name(payload),
                kind=self._kind(payload['name']),
                attributes=self.create_span_tags(payload),
                context=ctx)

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
                if payload.get("info", {}).get(call):
                    span.set_attribute("result", utils.redact(
                        payload["info"][call]["result"], 4096))
            # Store result of requests
            if payload.get("info", {}).get("requests"):
                span.set_attribute(
                    "status_code", payload["info"]["requests"]["status_code"])
            # pf9 start: a policy decision (or other data) is only known at
            # stop time, so merge any remaining namespaces here too
            stop_tags = _flatten_namespace_tags(
                payload.get("info", {}),
                skip=("db", "function", "requests", "etype", "message",
                      "host"))
            for tag_key, tag_value in stop_tags.items():
                span.set_attribute(tag_key, tag_value)
            # pf9 end
            # pf9 start: Set span status and error info
            if payload["info"].get("etype"):
                # status description has no SDK limit
                msg = payload["info"]["message"][:4096]
                span.set_attribute("error", True)
                span.set_status(self.trace_api.Status(
                    self.trace_api.StatusCode.ERROR, msg))
                span.add_event("log", {
                    "error.kind": payload["info"]["etype"],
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

        if info.get("db"):
            # DB calls
            tags["db.statement"] = info["db"]["statement"]
            tags["db.params"] = jsonutils.dumps(info["db"]["params"])
        elif info.get("request"):
            # WSGI call
            tags["http.path"] = info["request"]["path"]
            tags["http.query"] = info["request"]["query"]
            tags["http.method"] = info["request"]["method"]
            tags["http.scheme"] = info["request"]["scheme"]
        elif info.get("requests"):
            # requests call
            tags["http.path"] = info["requests"]["path"]
            tags["http.query"] = info["requests"]["query"]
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
        else:
            # pf9 start: generic passthrough for any other namespace so
            # future instrumentation needs no further driver edits
            tags.update(_flatten_namespace_tags(info, skip=("host",)))
            # pf9 end

        return tags
