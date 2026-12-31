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

import contextlib
import uuid

from oslo_utils import importutils
from oslo_utils import reflection

from osprofiler import profiler
from osprofiler import web

_dispatcher = importutils.try_import("oslo_messaging.rpc.dispatcher")
_transport = importutils.try_import("oslo_messaging.transport")

_SEND = _DISPATCH = None


@contextlib.contextmanager
def _span(name, **attributes):
    """A span that tells a failure from an answer such as "not found"."""
    profiler.start(name, info={"rpc": attributes})
    info = {}
    try:
        yield
    except _dispatcher.ExpectedException as ex:
        # part of the method's contract
        info["rpc"] = {"expected_error": reflection.get_class_name(
            ex.exc_info[1])}
        raise
    except Exception as ex:
        name = reflection.get_class_name(ex)
        # raised by the receiver, whose own span says whether it is a failure
        if name.endswith(("_Remote", ".RemoteError")):
            info["rpc"] = {"remote_error": name}
        else:
            info.update(etype=name, message=str(ex))
        raise
    finally:
        profiler.stop(info=info)


def _method(message):
    """The method called, or the object's own method behind object_action.

    nova-compute has no database access and sends nearly everything it reads
    or saves through object_action and object_class_action_versions, so those
    two names alone make different calls look like one repeated call.
    """
    method, args = message.get("method"), message.get("args")
    if isinstance(args, dict) and args.get("objmethod"):
        name, inst = args.get("objname"), args.get("objinst")
        if name is None and isinstance(inst, dict):
            name = inst.get("nova_object.name")
        return "%s.%s" % (name or method, args["objmethod"])
    return method


def _send(self, target, ctxt, message, *args, **kwargs):
    """Transport._send, with a span for an automatic trace."""
    p = profiler.get()
    if p is None or not p.always_on:
        return _SEND(self, target, ctxt, message, *args, **kwargs)
    # The service's serializer adds trace_info. A receiver with a stock
    # osprofiler takes it for a signed trace and records every SQL query, so
    # an automatic trace travels as a traceparent only.
    ctxt = {k: v for k, v in ctxt.items() if k != "trace_info"}
    with _span("rpc.send", method=_method(message), topic=target.topic,
               server=target.server):
        ctxt.update(web.get_trace_id_headers())
        return _SEND(self, target, ctxt, message, *args, **kwargs)


def _dispatch(self, incoming):
    """RPCDispatcher.dispatch, with a span for an automatic trace."""
    # Worker threads are reused and profiler.init() keeps a profiler that is
    # already there, so without clean() a message is recorded in the trace of
    # an earlier one.
    profiler.clean()
    try:
        ctxt = incoming.ctxt
        sampled = False
        if web._ALWAYS_ON and "trace_info" not in ctxt:
            base_id, parent_id, sampled = web.extract_w3c_context(ctxt)
        if not sampled:
            return _DISPATCH(self, incoming)

        profiler.init(None, base_id=str(uuid.UUID(base_id)),
                      parent_id=parent_id)
        with _span("rpc.receive", method=_method(incoming.message)):
            return _DISPATCH(self, incoming)
    finally:
        profiler.clean()


def enable():
    """Keep RPC messages in their own trace, and trace them automatically."""
    global _SEND, _DISPATCH
    if _transport is None or _dispatcher is None or _SEND is not None:
        return
    _SEND = _transport.Transport._send
    _DISPATCH = _dispatcher.RPCDispatcher.dispatch
    _transport.Transport._send = _send
    _dispatcher.RPCDispatcher.dispatch = _dispatch
