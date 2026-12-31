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

import contextlib
import logging as log

from oslo_utils import reflection

from osprofiler import profiler
from osprofiler import web

LOG = log.getLogger(__name__)

_DISABLED = False


def disable():
    """Disable tracing of all DB queries. Reduce a lot size of profiles."""
    global _DISABLED
    _DISABLED = True


def enable():
    """add_tracing adds event listeners for sqlalchemy."""

    global _DISABLED
    _DISABLED = False


def add_tracing(sqlalchemy, engine, name, hide_result=True):
    """Add tracing to all sqlalchemy calls."""

    if _DISABLED:
        return
    # pf9 start: listen per connection and only for a signed trace, so that
    # untraced and automatically traced requests pay nothing per query
    before = _before_cursor_execute(name)
    after = _after_cursor_execute(hide_result=hide_result)

    def on_connect(conn, *branch):
        # SQLAlchemy 1.4 also reports branches, which share conn's listeners
        if any(branch) or profiler.get() is None or _skip_sql():
            return
        sqlalchemy.event.listen(conn, "before_cursor_execute", before)
        sqlalchemy.event.listen(conn, "after_cursor_execute", after)

    sqlalchemy.event.listen(engine, "engine_connect", on_connect)
    # SQLAlchemy 2.0 allows this one on an engine only. It runs only on errors.
    sqlalchemy.event.listen(engine, "handle_error", handle_error)
    # pf9 end


@contextlib.contextmanager
def wrap_session(sqlalchemy, sess):
    with sess as s:
        if not getattr(s.bind, "traced", False):
            add_tracing(sqlalchemy, s.bind, "db")
            s.bind.traced = True
        yield s


def _skip_sql():
    """True when the current trace must not record SQL spans.

    Always-on traces skip SQL unless [profiler] always_on_sql is set, because
    each query adds a span inside the request. Signed traces keep it.

    MUST gate all three listeners, never just the before-hook: there is one
    start (_before_cursor_execute) and two stops (_after_cursor_execute and
    handle_error). Gating only the start desynchronises the span stack, so the
    first query's stop pops the WSGI span and the second raises IndexError out
    of profiler.stop() into the request. See precondition 6.
    """
    return profiler.is_always_on() and not web._ALWAYS_ON_SQL


def _before_cursor_execute(name):
    """Add listener that will send trace info before query is executed."""

    def handler(conn, cursor, statement, params, context, executemany):
        if _skip_sql():
            return
        info = {"db": {
            "statement": statement,
            # values can be personal data, so automatic traces leave them out
            "params": None if profiler.is_always_on() else params}
        }
        profiler.start(name, info=info)
        # pf9: the profiler whose span this query has open, see handle_error
        conn._osprofiler = profiler.get()

    return handler


def _after_cursor_execute(hide_result=True):
    """Add listener that will send trace info after query is executed.

    :param hide_result: Boolean value to hide or show SQL result in trace.
                        True - hide SQL result (default).
                        False - show SQL result in trace.
    """

    def handler(conn, cursor, statement, params, context, executemany):
        if _skip_sql():
            return
        conn._osprofiler = None
        if not hide_result:
            # Add SQL result to trace info in *-stop phase
            info = {
                "db": {
                    "result": str(cursor._rows)
                }
            }
            profiler.stop(info=info)
        else:
            profiler.stop()

    return handler


def handle_error(exception_context):
    """Handle SQLAlchemy errors"""
    # pf9: SQLAlchemy also reports errors from before a query starts, such as a
    # bad parameter or a lost connection. Those have no span of their own, and
    # a stop would close the caller's.
    conn = exception_context.connection
    p = getattr(conn, "_osprofiler", None)
    if p is None or p is not profiler.get():
        return
    conn._osprofiler = None
    exception_class_name = reflection.get_class_name(
        exception_context.original_exception)
    original_exception = str(exception_context.original_exception)

    info = {
        "etype": exception_class_name,
        "message": original_exception,
        "db": {
            "original_exception": original_exception,
        }
    }
    profiler.stop(info=info)
    LOG.debug("OSProfiler has handled SQLAlchemy error: %s",
              original_exception)
