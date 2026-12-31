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

import collections
import datetime
import functools
import inspect
import logging
import re
import socket
import threading

from oslo_utils import importutils
from oslo_utils import reflection
from oslo_utils import uuidutils

from osprofiler import _utils as utils
from osprofiler import notifier


_oslo_ctx = importutils.try_import("oslo_context.context")


# NOTE(boris-42): Thread safe storage for profiler instances.
__local_ctx = threading.local()


# pf9 start: stamp every log record with the active OTLP trace and span id,
# in the hex form OpenObserve shows, and "0" (the OTel logging default)
# when untraced. Text logs carry them through %(color)s, which oslo.log's
# ContextFormatter defaults to "" when absent, so a format using it stays
# safe on images without this fork (ColorHandler, unused in the charts,
# would overwrite it)
class _LogExtra(object):
    """The ids as record.extra, all that oslo.log's JSONFormatter prints.

    A class attribute and not an instance one, because Logger.makeRecord
    raises KeyError when a caller passes an "extra" key that is already in the
    record's __dict__, and because oslo.privsep serializes that __dict__.
    """

    def __get__(self, record, owner=None):
        if record is None:
            return self
        return {"otelTraceID": record.otelTraceID,
                "otelSpanID": record.otelSpanID}


class _LogRecord(logging.LogRecord):
    extra = _LogExtra()


# Loggers that write ERROR for ordinary client mistakes, such as a 404
_EXPECTED_ERROR_LOGGERS = ("keystone.server.flask.application",)


def _error_span(p, record):
    """Record an ERROR log line as a short failed span of the active trace.

    Work can fail long after the request that asked for it was answered, for
    example a VM build. The service then catches the error and only logs it, so
    no open span is left to mark as failed.
    """
    if (getattr(__local_ctx, "in_error_span", False)
            or record.name.startswith("osprofiler")
            or record.name in _EXPECTED_ERROR_LOGGERS):
        return
    __local_ctx.in_error_span = True
    try:
        exc_type = record.exc_info[0] if record.exc_info else None
        p.start("log.error", info={"log": {"logger": record.name}})
        p.stop(info={"etype": exc_type.__name__ if exc_type else "log",
                     "message": record.getMessage()})
    except Exception:  # nosec: tracing must never break a log call
        pass
    finally:
        __local_ctx.in_error_span = False


def _install_log_ids():
    base = logging.getLogRecordFactory()
    if getattr(base, "_osprofiler", False):
        return
    untraced = {"otelTraceID": "0", "otelSpanID": "0"}

    def factory(*args, **kwargs):
        record = base(*args, **kwargs)
        if type(record) is logging.LogRecord:
            record.__class__ = _LogRecord
        p = getattr(__local_ctx, "profiler", None)
        if p is None:
            record.__dict__.update(untraced)
            return record
        # one uuid parse per span, not per record
        sid = p.get_id()
        cached = p._log_ids
        if cached is None or cached[0] is not sid:
            tid = "%032x" % utils.uuid_to_int128(p.get_base_id())
            spid = "%016x" % utils.shorten_id(sid)
            ids = {"otelTraceID": tid, "otelSpanID": spid}
            ids["color"] = "[trace=%s span=%s] " % (tid, spid)
            cached = p._log_ids = (sid, ids)
        record.__dict__.update(cached[1])
        # makeLogRecord() builds a blank record, with no level, to fill in
        if (record.levelno or 0) >= logging.ERROR:
            _error_span(p, record)
        return record
    factory._osprofiler = True
    logging.setLogRecordFactory(factory)


# oslo.middleware's ID_FORMAT
_REQ_ID_RE = re.compile(r"req-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-"
                        r"[a-f0-9]{4}-[a-f0-9]{12}")


def _clean_ids(rid, gid, inbound):
    """Request ids fit to record: server-made, oslo format only."""
    # glance adopts the inbound X-OpenStack-Request-ID as its own id
    # (prefixing "req-"), so that id is the caller's, never ours
    if inbound and rid in (inbound, "req-" + inbound):
        rid, gid = "", gid or inbound
    ok = _REQ_ID_RE.fullmatch
    return {"request_id": rid if rid and ok(rid) else "",
            "global_request_id": gid if gid and ok(gid) else ""}


_install_log_ids()
# pf9 end


def clean():
    __local_ctx.profiler = None


def _ensure_no_multiple_traced(traceable_attrs):
    for attr_name, attr in traceable_attrs:
        traced_times = getattr(attr, "__traced__", 0)
        if traced_times:
            raise ValueError("Can not apply new trace on top of"
                             " previously traced attribute '%s' since"
                             " it has been traced %s times previously"
                             % (attr_name, traced_times))


def init(hmac_key, base_id=None, parent_id=None):
    """Init profiler instance for current thread.

    You should call profiler.init() before using osprofiler.
    Otherwise profiler.start() and profiler.stop() methods won't do anything.

    :param hmac_key: secret key to sign trace information.
    :param base_id: Used to bind all related traces.
    :param parent_id: Used to build tree of traces.
    :returns: Profiler instance
    """
    if get() is None:
        __local_ctx.profiler = _Profiler(hmac_key, base_id=base_id,
                                         parent_id=parent_id)
    return __local_ctx.profiler


def get():
    """Get profiler instance.

    :returns: Profiler instance or None if profiler wasn't inited.
    """
    return getattr(__local_ctx, "profiler", None)


def is_always_on():
    """True when the current thread's trace was started without a signing key.

    Always-on traces come from an edge-minted W3C traceparent rather than a
    signed header, and they deliberately skip SQL spans. Returns False when
    there is no profiler at all, so callers can use it as a plain guard.
    """
    p = get()
    return p is not None and getattr(p, "always_on", False)


def start(name, info=None):
    """Send new start notification if profiler instance is presented.

    :param name: The name of action. E.g. wsgi, rpc, db, etc..
    :param info: Dictionary with extra trace information. For example in wsgi
                  it can be url, in rpc - message or in db sql - request.
    """
    profiler = get()
    if profiler:
        profiler.start(name, info=info)


def stop(info=None):
    """Send new stop notification if profiler instance is presented."""
    profiler = get()
    if profiler:
        profiler.stop(info=info)


def trace(name, info=None, hide_args=False, hide_result=True,
          allow_multiple_trace=True):
    """Trace decorator for functions.

    Very useful if you would like to add trace point on existing function:

    >>  @profiler.trace("my_point")
    >>  def my_func(self, some_args):
    >>      #code

    :param name: The name of action. E.g. wsgi, rpc, db, etc..
    :param info: Dictionary with extra trace information. For example in wsgi
                 it can be url, in rpc - message or in db sql - request.
    :param hide_args: Don't push to trace info args and kwargs. Quite useful
                      if you have some info in args that you wont to share,
                      e.g. passwords.
    :param hide_result: Boolean value to hide/show function result in trace.
                        True - hide function result (default).
                        False - show function result in trace.
    :param allow_multiple_trace: If the wrapped function has already been
                                 traced either allow the new trace to occur
                                 or raise a value error denoting that multiple
                                 tracing is not allowed (by default allow).
    """
    if not info:
        info = {}
    else:
        info = info.copy()
    info["function"] = {}

    def decorator(f):
        trace_times = getattr(f, "__traced__", 0)
        if not allow_multiple_trace and trace_times:
            raise ValueError("Function '%s' has already"
                             " been traced %s times" % (f, trace_times))

        try:
            f.__traced__ = trace_times + 1
        except AttributeError:
            # Tries to work around the following:
            #
            # AttributeError: 'instancemethod' object has no
            # attribute '__traced__'
            try:
                f.im_func.__traced__ = trace_times + 1
            except AttributeError:  # nosec
                pass

        @functools.wraps(f)
        def wrapper(*args, **kwargs):
            # NOTE(tovin07): Workaround for this issue
            # F823 local variable 'info'
            # (defined in enclosing scope on line xxx)
            # referenced before assignment
            # pf9: return before str(args), which costs about 150 us for a nova
            # Instance, on every call that no signed trace is watching
            p = get()
            if p is None or p.always_on:
                return f(*args, **kwargs)
            # copied, because concurrent calls must not share the arguments
            info_ = dict(info, function=dict(info["function"]))
            if "name" not in info_["function"]:
                # Get this once (as it should **not** be changing in
                # subsequent calls).
                info_["function"]["name"] = reflection.get_callable_name(f)

            if not hide_args:
                info_["function"]["args"] = str(args)
                info_["function"]["kwargs"] = str(kwargs)

            stop_info = None
            # pf9 start: a failed start pushes nothing, so it must not stop
            start(name, info=info_)
            # pf9 end
            try:
                result = f(*args, **kwargs)
            except Exception as ex:
                # pf9: oslo.messaging wraps a declared error in
                # ExpectedException, which has no message of its own
                exc_info = getattr(ex, "exc_info", None)
                if isinstance(exc_info, tuple) and exc_info[1]:
                    ex = exc_info[1]
                stop_info = {
                    "etype": reflection.get_class_name(ex),
                    "message": str(ex)
                }
                raise
            else:
                if not hide_result:
                    stop_info = {"function": {"result": repr(result)}}
                return result
            finally:
                stop(info=stop_info)

        return wrapper

    return decorator


def trace_cls(name, info=None, hide_args=False, hide_result=True,
              trace_private=False, allow_multiple_trace=True,
              trace_class_methods=False, trace_static_methods=False):
    """Trace decorator for instances of class .

    Very useful if you would like to add trace point on existing method:

    >>  @profiler.trace_cls("rpc")
    >>  RpcManagerClass(object):
    >>
    >>      def my_method(self, some_args):
    >>          pass
    >>
    >>      def my_method2(self, some_arg1, some_arg2, kw=None, kw2=None)
    >>          pass
    >>

    :param name: The name of action. E.g. wsgi, rpc, db, etc..
    :param info: Dictionary with extra trace information. For example in wsgi
                 it can be url, in rpc - message or in db sql - request.
    :param hide_args: Don't push to trace info args and kwargs. Quite useful
                      if you have some info in args that you wont to share,
                      e.g. passwords.
    :param hide_result: Boolean value to hide/show function result in trace.
                        True - hide function result (default).
                        False - show function result in trace.
    :param trace_private: Trace methods that starts with "_". It wont trace
                          methods that starts "__" even if it is turned on.
    :param trace_static_methods: Trace staticmethods. This may be prone to
                                 issues so careful usage is recommended (this
                                 is also why this defaults to false).
    :param trace_class_methods: Trace classmethods. This may be prone to
                                issues so careful usage is recommended (this
                                is also why this defaults to false).
    :param allow_multiple_trace: If wrapped attributes have already been
                                 traced either allow the new trace to occur
                                 or raise a value error denoting that multiple
                                 tracing is not allowed (by default allow).
    """

    def trace_checker(attr_name, to_be_wrapped):
        if attr_name.startswith("__"):
            # Never trace really private methods.
            return (False, None)
        if not trace_private and attr_name.startswith("_"):
            return (False, None)
        if isinstance(to_be_wrapped, staticmethod):
            if not trace_static_methods:
                return (False, None)
            return (True, staticmethod)
        if isinstance(to_be_wrapped, classmethod):
            if not trace_class_methods:
                return (False, None)
            return (True, classmethod)
        return (True, None)

    def decorator(cls):
        clss = cls if inspect.isclass(cls) else cls.__class__
        mro_dicts = [c.__dict__ for c in inspect.getmro(clss)]
        traceable_attrs = []
        traceable_wrappers = []
        for attr_name, attr in inspect.getmembers(cls):
            if not (inspect.ismethod(attr) or inspect.isfunction(attr)):
                continue
            wrapped_obj = None
            for cls_dict in mro_dicts:
                if attr_name in cls_dict:
                    wrapped_obj = cls_dict[attr_name]
                    break
            should_wrap, wrapper = trace_checker(attr_name, wrapped_obj)
            if not should_wrap:
                continue
            traceable_attrs.append((attr_name, attr))
            traceable_wrappers.append(wrapper)
        if not allow_multiple_trace:
            # Check before doing any other further work (so we don't
            # halfway trace this class).
            _ensure_no_multiple_traced(traceable_attrs)
        for i, (attr_name, attr) in enumerate(traceable_attrs):
            wrapped_method = trace(name, info=info, hide_args=hide_args,
                                   hide_result=hide_result)(attr)
            wrapper = traceable_wrappers[i]
            if wrapper is not None:
                wrapped_method = wrapper(wrapped_method)
            setattr(cls, attr_name, wrapped_method)
        return cls

    return decorator


class TracedMeta(type):
    """Metaclass to comfortably trace all children of a specific class.

    Possible usage:

    >>>  class RpcManagerClass(object, metaclass=profiler.TracedMeta):
    >>>      __trace_args__ = {'name': 'rpc',
    >>>                        'info': None,
    >>>                        'hide_args': False,
    >>>                        'hide_result': True,
    >>>                        'trace_private': False}
    >>>
    >>>      def my_method(self, some_args):
    >>>          pass
    >>>
    >>>      def my_method2(self, some_arg1, some_arg2, kw=None, kw2=None)
    >>>          pass

    Adding of this metaclass requires to set __trace_args__ attribute to the
    class we want to modify. __trace_args__ is the dictionary with one
    mandatory key included - "name", that will define name of action to be
    traced - E.g. wsgi, rpc, db, etc...
    """
    def __init__(cls, cls_name, bases, attrs):
        super().__init__(cls_name, bases, attrs)

        trace_args = dict(getattr(cls, "__trace_args__", {}))
        trace_private = trace_args.pop("trace_private", False)
        allow_multiple_trace = trace_args.pop("allow_multiple_trace", True)
        if "name" not in trace_args:
            raise TypeError("Please specify __trace_args__ class level "
                            "dictionary attribute with mandatory 'name' key - "
                            "e.g. __trace_args__ = {'name': 'rpc'}")

        traceable_attrs = []
        for attr_name, attr_value in attrs.items():
            if not (inspect.ismethod(attr_value)
                    or inspect.isfunction(attr_value)):
                continue
            if attr_name.startswith("__"):
                continue
            if not trace_private and attr_name.startswith("_"):
                continue
            traceable_attrs.append((attr_name, attr_value))
        if not allow_multiple_trace:
            # Check before doing any other further work (so we don't
            # halfway trace this class).
            _ensure_no_multiple_traced(traceable_attrs)
        for attr_name, attr_value in traceable_attrs:
            setattr(cls, attr_name, trace(**trace_args)(getattr(cls,
                                                                attr_name)))


class Trace:

    def __init__(self, name, info=None):
        """With statement way to use profiler start()/stop().


        >> with profiler.Trace("rpc", info={"any": "values"})
        >>    some code

        instead of

        >> profiler.start()
        >> try:
        >>    your code
        >> finally:
              profiler.stop()
        """
        self._name = name
        self._info = info

    def __enter__(self):
        start(self._name, info=self._info)

    def __exit__(self, etype, value, traceback):
        info = None
        if etype:
            info = {
                "etype": reflection.get_class_name(etype),
                "message": value.args[0] if value.args else None
            }
        stop(info=info)


# pf9: neutron checks every attribute of every row, so one list can be denied
# hundreds of times. The first ones say why; each more costs about 0.2 ms.
MAX_AUTOMATIC_DENIALS = 10
# pf9: seconds from which a query in an automatic trace gets its own span, and
# how many such spans one request can have
SLOW_QUERY = 0.1
MAX_AUTOMATIC_QUERIES = 10


class _Profiler:

    def __init__(self, hmac_key, base_id=None, parent_id=None):
        self.hmac_key = hmac_key
        # pf9: a trace started from an edge-minted W3C traceparent carries no
        # signing key, so `hmac_key is None` IS the always-on marker. It is the
        # only mode field that already crosses RPC, because every service's
        # ProfilerRequestContextSerializer sends {"hmac_key", "base_id",
        # "parent_id"} and calls profiler.init(**trace_info) on the far side.
        # So the mode reaches nova-compute and cinder-volume with no change to
        # nova, cinder, glance or neutron. Deliberately not a sentinel string:
        # any truthy value could reach utils.signed_pack and become a forgeable
        # signing key.
        self.always_on = hmac_key is None
        self._denials = 0
        # pf9: SQL of an automatic trace, see count_query()
        self._queries = self._query_spans = 0
        self._query_time = 0.0
        if not base_id:
            base_id = str(uuidutils.generate_uuid())
        self._trace_stack = collections.deque([base_id, parent_id or base_id])
        self._name = collections.deque()
        self._host = socket.gethostname()
        # pf9: web.py sets this to the (stale, reused thread) context
        # current at request start; stop() must not use it
        self._ctx0 = None
        self._log_ids = None
        # pf9: inbound X-OpenStack-Request-ID, set by web.py
        self.inbound_request_id = None
        # pf9: set on every span, so that a collector can tell manual traces
        # from automatic ones, and a change from a read, before it has seen
        # the request's own span, which ends last
        self.tags = {"osprofiler.mode": "auto" if self.always_on else "signed"}

    def get_shorten_id(self, uuid_id):
        """Return shorten id of a uuid that will be used in OpenTracing drivers

        :param uuid_id: A string of uuid that was generated by uuidutils
        :returns: A shorter 64-bit long id
        """
        return format(utils.shorten_id(uuid_id), "x")

    def get_base_id(self):
        """Return base id of a trace.

        Base id is the same for all elements in one trace. It's main goal is
        to be able to retrieve by one request all trace elements from storage.
        """
        return self._trace_stack[0]

    def get_parent_id(self):
        """Returns parent trace element id."""
        return self._trace_stack[-2]

    def get_id(self):
        """Returns current trace element id."""
        return self._trace_stack[-1]

    def start(self, name, info=None):
        """Start new event.

        Adds new trace_id to trace stack and sends notification
        to collector. With "info" and 3 ids:
        base_id - to be able to retrieve all trace elements by one query
        parent_id - to build tree of events (not just a list)
        trace_id - current event id.

        :param name: name of trace element (db, wsgi, rpc, etc..)
        :param info: Dictionary with any useful information related to this
                     trace element. (sql request, rpc message or url...)
        """

        # pf9: an automatic trace records a policy check only if it is not
        # allowed, which is known at stop. One neutron list makes 25 checks
        # and a span for each took 20 to 30% more CPU on the whole request.
        if self.always_on and name == "rbac.enforce":
            self._name.append(name)
            return
        self._start(name, info)

    def count_query(self, statement, seconds, error=None):
        """Add one finished SQL query to the totals of an automatic trace.

        A span for each query slowed neutron network lists, with 17 queries, by
        a third under load. So only slow and failed queries get one.
        """
        self._queries += 1
        self._query_time += seconds
        if ((error or seconds >= SLOW_QUERY)
                and self._query_spans < MAX_AUTOMATIC_QUERIES):
            self._query_spans += 1
            self._start("db", {"db": {"statement": statement}}, ago=seconds)
            self.stop(error)

    def _start(self, name, info, ago=None):
        info = info or {}
        info["host"] = self._host
        self._name.append(name)
        self._trace_stack.append(str(uuidutils.generate_uuid()))
        # pf9 start: undo the push when the notifier raises
        try:
            self._notify("%s-start" % name, info, ago)
        except BaseException:
            self._name.pop()
            self._trace_stack.pop()
            raise
        # pf9 end

    def stop(self, info=None):
        """Finish latest event.

        Same as a start, but instead of pushing trace_id to stack it pops it.

        :param info: Dict with useful info. It will be send in notification.
        """
        # pf9: a stop with no matching start must not raise into the service
        if not self._name:
            return
        info = info or {}
        info["host"] = self._host
        name = self._name.pop()
        if self.always_on and name == "rbac.enforce":
            if ((info.get("rbac") or {}).get("decision") == "allow"
                    or self._denials >= MAX_AUTOMATIC_DENIALS):
                return
            self._denials += 1
            self._start(name, dict(info))
            self._name.pop()
        # pf9: the outermost span of this service carries the SQL totals
        if self._queries and not self._name:
            info["sql"] = {"count": self._queries,
                           "total_ms": round(self._query_time * 1000, 2)}
            self._queries, self._query_time = 0, 0.0
        # pf9: the request ids oslo.log prints, as span attributes; db spans
        # skip it since their parent span already carries it
        if name != "db":
            ids = info.get("openstack")
            if ids is None and _oslo_ctx:
                ctx = _oslo_ctx.get_current()
                if ctx is not None and ctx is not self._ctx0:
                    ids = {"request_id": ctx.request_id,
                           "global_request_id": ctx.global_request_id}
            if ids is not None:
                info["openstack"] = _clean_ids(
                    ids.get("request_id"), ids.get("global_request_id"),
                    self.inbound_request_id)
        try:
            self._notify("%s-stop" % name, info)
        finally:
            self._trace_stack.pop()

    def _notify(self, name, info, ago=None):
        payload = {
            "name": name,
            "base_id": self.get_base_id(),
            "trace_id": self.get_id(),
            "parent_id": self.get_parent_id(),
            "timestamp": datetime.datetime.utcnow().strftime(
                "%Y-%m-%dT%H:%M:%S.%f"),
            "tags": self.tags,
        }
        if info:
            payload["info"] = info
        if ago:
            # pf9: the span began this many seconds before now
            payload["ago"] = ago

        notifier.notify(payload)
