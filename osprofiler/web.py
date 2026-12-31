# Copyright 2014 Mirantis Inc.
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

import re
import uuid

from oslo_utils import reflection
import webob.dec

from osprofiler import _utils as utils
from osprofiler import profiler


# Trace keys that are required or optional, any other
# keys that are present will cause the trace to be rejected...
_REQUIRED_KEYS = ("base_id", "hmac_key")
_OPTIONAL_KEYS = ("parent_id",)

#: Http header that will contain the needed traces data.
X_TRACE_INFO = "X-Trace-Info"

#: Http header that will contain the traces data hmac (that will be validated).
X_TRACE_HMAC = "X-Trace-HMAC"

# pf9 start: W3C Trace Context support for distributed tracing
W3C_TRACEPARENT = "traceparent"

_W3C_TRACEPARENT_RE = re.compile(
    r'^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$'
)


def extract_w3c_context(headers):
    """Extract W3C trace context from request headers.

    :returns: (trace_id, parent_id, sampled). All None/False when absent or
              malformed.

    The sampled bit used to be parsed and thrown away, which silently ignored
    the edge's sampling decision: a "...-00" traceparent traced anyway, so
    TraceIdRatioBased at the ingress reduced nothing. Callers must honour it.
    """
    traceparent = headers.get(W3C_TRACEPARENT) or headers.get("Traceparent")
    if not traceparent:
        return None, None, False
    match = _W3C_TRACEPARENT_RE.match(traceparent.lower())
    if match:
        version, trace_id, parent_id, flags = match.groups()
        if version == "00":
            # flags is a bit field; bit 0 is "sampled"
            return trace_id, parent_id, bool(int(flags, 16) & 0x01)
    return None, None, False


def generate_traceparent(trace_id=None, parent_id=None, sampled=True):
    """Generate W3C traceparent header."""
    if trace_id is None:
        trace_id = uuid.uuid4().hex
    if parent_id is None:
        parent_id = uuid.uuid4().hex[:16]
    flags = "01" if sampled else "00"
    return "00-{}-{}-{}".format(trace_id, parent_id, flags)


def get_trace_id_headers():
    """Get trace headers for outgoing requests.

    The traceparent goes out for BOTH modes, the signed headers only when we
    actually hold a key. This whole function used to be gated on
    `p.hmac_key`, so an always-on trace (which has none by definition) emitted
    no headers at all, traceparent included, and died at the first HTTP hop.
    The edge mints once at the front door; this is what carries the id through
    every hop after it, including the many that never touch the edge.
    """
    p = profiler.get()
    if not p:
        return {}

    headers = {}
    # pf9: W3C traceparent, emitted regardless of mode
    if p.get_id() != p.get_base_id():
        base_id = p.get_base_id().replace("-", "")
        span_id = format(utils.shorten_id(p.get_id()), "016x")
        headers[W3C_TRACEPARENT] = generate_traceparent(base_id, span_id)

    if p.hmac_key:
        data = {"base_id": p.get_base_id(), "parent_id": p.get_id()}
        pack = utils.signed_pack(data, p.hmac_key)
        headers[X_TRACE_INFO] = pack[0]
        headers[X_TRACE_HMAC] = pack[1]

    return headers
# pf9 end


_ENABLED = None
_HMAC_KEYS = None
# pf9: [profiler] always_on and always_on_sql
_ALWAYS_ON = False
_ALWAYS_ON_SQL = False


def disable():
    """Disable middleware."""
    global _ENABLED
    _ENABLED = False


def enable(hmac_keys=None, always_on=False, always_on_sql=False):
    """Enable middleware.

    :param hmac_keys: Comma-separated HMAC keys for traditional tracing.
    :param always_on: Also trace requests that carry no signed header.
    :param always_on_sql: Record SQL queries in those traces too.
    """
    global _ENABLED, _HMAC_KEYS, _ALWAYS_ON, _ALWAYS_ON_SQL
    _ENABLED = True
    _ALWAYS_ON = always_on
    _ALWAYS_ON_SQL = always_on_sql
    _HMAC_KEYS = utils.split(hmac_keys or "")


# pf9 start: WsgiMiddleware with W3C traceparent support
class WsgiMiddleware:
    """WSGI Middleware that enables tracing for an application."""

    def __init__(self, application, hmac_keys=None, enabled=False,
                 always_on=False, **kwargs):
        """Initialize middleware with api-paste.ini arguments.

        :param application: wsgi app
        :param hmac_keys: Only trace header signed with these keys will be
                          processed.
        :param enabled: Enable/disable middleware.
        :param always_on: Same as [profiler] always_on, for one paste filter.
        :param kwargs: Other keyword arguments (ignored).
        """
        self.application = application
        self.name = "wsgi"
        self.enabled = self._str_to_bool(enabled)
        self.always_on = self._str_to_bool(always_on)
        self.hmac_keys = utils.split(hmac_keys or "")

    @staticmethod
    def _str_to_bool(value):
        """Convert string to boolean (for paste.deploy config)."""
        if isinstance(value, bool):
            return value
        if value is None:
            return False
        return str(value).lower() in ('true', '1', 'yes', 'on')

    @classmethod
    def factory(cls, global_conf, **local_conf):
        def filter_(app):
            return cls(app, **local_conf)
        return filter_

    def _trace_is_valid(self, trace_info):
        if not isinstance(trace_info, dict):
            return False
        trace_keys = set(trace_info.keys())
        if not all(k in trace_keys for k in _REQUIRED_KEYS):
            return False
        if trace_keys.difference(_REQUIRED_KEYS + _OPTIONAL_KEYS):
            return False
        return True

    def _automatic_trace(self, environ):
        """Ids of the automatic trace this request belongs to, or None."""
        if not (self.always_on or _ALWAYS_ON):
            return None
        traceparent = environ.get("HTTP_TRACEPARENT")
        if traceparent:
            # malformed or not sampled: the edge decided, do not start our own
            base_id, parent_id, sampled = extract_w3c_context(
                {W3C_TRACEPARENT: traceparent})
            if not sampled:
                return None
            return {"hmac_key": None, "base_id": str(uuid.UUID(base_id)),
                    "parent_id": parent_id}
        # Changes made inside the DU, such as a VM HA evacuation, never pass
        # the edge. Reads are left out, because they are mostly polling, and
        # so are logins, which are the most frequent POST of all.
        if (environ["REQUEST_METHOD"] in ("GET", "HEAD", "OPTIONS")
                or environ.get("PATH_INFO", "").endswith("/auth/tokens")):
            return None
        return {"hmac_key": None}

    def __call__(self, environ, start_response):
        # An untraced request, which is nearly all of them, pays for these
        # lookups only and not for a webob request and response.
        if ("HTTP_X_TRACE_INFO" not in environ
                and self._automatic_trace(environ) is None):
            return self.application(environ, start_response)
        return self._traced(environ, start_response)

    @webob.dec.wsgify
    def _traced(self, request):
        if (_ENABLED is not None and not _ENABLED
                or _ENABLED is None and not self.enabled):
            return request.get_response(self.application)

        trace_info = utils.signed_unpack(request.headers.get(X_TRACE_INFO),
                                         request.headers.get(X_TRACE_HMAC),
                                         _HMAC_KEYS or self.hmac_keys)

        if not self._trace_is_valid(trace_info):
            # No valid signature. hmac_key None marks an automatic trace, see
            # _Profiler.__init__.
            trace_info = self._automatic_trace(request.environ)
            if trace_info is None:
                return request.get_response(self.application)

        # NOTE(pf9): the inbound traceparent deliberately does NOT override the
        # base_id of a signed trace. It used to, unconditionally, which meant
        # that the moment anything upstream started minting traceparents (an
        # ingress with the otel module on, say) every signed --os-profile trace
        # had its base_id rewritten per HTTP request. The trace fragmented and
        # the id the CLI printed returned nothing. The override now only
        # applies on the always-on path, where the traceparent IS the trace.

        info = {
            "request": {
                "path": request.path,
                "query": request.query_string,
                "method": request.method,
                "scheme": request.scheme
            }
        }
        # clean() first: profiler.init() is a no-op when the thread already
        # holds a profiler, and under eventlet a greenthread is reused across
        # requests, so a leaked profiler would silently attach this request to
        # the previous one's trace. The middleware's decision must always win.
        profiler.clean()
        profiler.init(**trace_info)
        p = profiler.get()
        if p is not None:
            p.inbound_request_id = request.headers.get(
                "X-Openstack-Request-Id")
            p.tags["entry.method"] = request.method
            p._ctx0 = (profiler._oslo_ctx.get_current()
                       if profiler._oslo_ctx else None)
        profiler.start(self.name, info=info)
        response = None
        stop_info = {}
        try:
            response = request.get_response(self.application)
            return response
        except BaseException as ex:
            stop_info = {"etype": reflection.get_class_name(ex),
                         "message": str(ex)}
            raise
        finally:
            # pf9: RequestId sits inside us in keystone and is absent in
            # glance, so read its ids at stop; without it profiler.stop
            # falls back to the request's oslo context
            env = request.environ
            if env.get("openstack.request_id"):
                stop_info["openstack"] = {
                    "request_id": env["openstack.request_id"],
                    "global_request_id":
                        env.get("openstack.global_request_id")}
            if response is not None:
                stop_info["http"] = {"status_code": response.status_int}
            profiler.stop(info=stop_info)
            profiler.clean()

# pf9 end
