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

from unittest import mock

import sqlalchemy as sa

from osprofiler import notifier
from osprofiler import profiler
from osprofiler import sqlalchemy
from osprofiler.tests import test


class SqlalchemyTracingTestCase(test.TestCase):

    @mock.patch("osprofiler.sqlalchemy.profiler")
    def test_before_execute(self, mock_profiler):
        mock_profiler.is_always_on.return_value = False
        handler = sqlalchemy._before_cursor_execute("sql")

        handler(mock.MagicMock(), 1, 2, 3, 4, 5)
        expected_info = {"db": {"statement": 2, "params": 3}}
        mock_profiler.start.assert_called_once_with("sql", info=expected_info)

    @mock.patch("osprofiler.sqlalchemy.profiler")
    def test_after_execute(self, mock_profiler):
        mock_profiler.is_always_on.return_value = False
        handler = sqlalchemy._after_cursor_execute()
        handler(mock.MagicMock(), 1, 2, 3, 4, 5)
        mock_profiler.stop.assert_called_once_with()

    @mock.patch("osprofiler.sqlalchemy.profiler")
    def test_after_execute_with_sql_result(self, mock_profiler):
        mock_profiler.is_always_on.return_value = False
        handler = sqlalchemy._after_cursor_execute(hide_result=False)
        cursor = mock.MagicMock()
        cursor._rows = (1,)
        handler(mock.MagicMock(), cursor, 2, 3, 4, 5)
        info = {
            "db": {
                "result": str(cursor._rows)
            }
        }
        mock_profiler.stop.assert_called_once_with(info=info)

    @mock.patch("osprofiler.sqlalchemy._before_cursor_execute")
    @mock.patch("osprofiler.sqlalchemy._after_cursor_execute")
    def test_disable_and_enable(self, mock_after_exc, mock_before_exc):
        sqlalchemy.disable()

        sa = mock.MagicMock()
        engine = mock.MagicMock()
        sqlalchemy.add_tracing(sa, engine, "sql")
        self.assertFalse(mock_after_exc.called)
        self.assertFalse(mock_before_exc.called)

        sqlalchemy.enable()
        sqlalchemy.add_tracing(sa, engine, "sql")
        self.assertTrue(mock_after_exc.called)
        self.assertTrue(mock_before_exc.called)


class EngineTestCase(test.TestCase):
    """The listeners on a real engine."""

    def setUp(self):
        super().setUp()
        profiler.clean()
        self.addCleanup(profiler.clean)
        self.engine = sa.create_engine("sqlite://",
                                       poolclass=sa.pool.StaticPool)
        with self.engine.begin() as conn:
            conn.execute(sa.text("create table t (id integer primary key)"))
        sqlalchemy.add_tracing(sa, self.engine, "db")
        self.payloads = []
        notifier.set(self.payloads.append)
        self.addCleanup(notifier.set, notifier._noop_notifier)

    def _run(self, *statements):
        self.payloads.clear()
        with self.engine.connect() as conn:
            for statement in statements:
                conn.execute(sa.text(statement))
        return [p["name"] for p in self.payloads]

    def test_signed_trace_records_each_query_once(self):
        profiler.init("key")
        self.assertEqual(["db-start", "db-stop"] * 2,
                         self._run("select 1", "select 2"))

    def test_untraced_and_automatic_requests_get_no_listener(self):
        with mock.patch.object(sqlalchemy, "_skip_sql",
                               wraps=sqlalchemy._skip_sql) as skip:
            self.assertEqual([], self._run("select 1"))
            skip.assert_not_called()
            profiler.init(None)
            self.assertEqual([], self._run("select 1", "select 2"))
            # asked once for the connection and never per query
            self.assertEqual(1, skip.call_count)

    def _automatic(self, *statements):
        """Run a request with always_on_sql and return its payloads."""
        profiler.init(None)
        self.payloads.clear()
        profiler.start("wsgi")
        try:
            with mock.patch("osprofiler.web._ALWAYS_ON_SQL", True), \
                    self.engine.connect() as conn:
                for statement, params in statements:
                    conn.execute(sa.text(statement), params)
        finally:
            profiler.stop()
        return self.payloads

    def test_automatic_request_counts_its_queries(self):
        start, stop = self._automatic(*[("select :a", {"a": 7})] * 3)
        self.assertEqual("wsgi-stop", stop["name"])
        self.assertEqual(3, stop["info"]["sql"]["count"])
        self.assertGreater(stop["info"]["sql"]["total_ms"], 0)

    def test_automatic_request_shows_slow_queries_without_values(self):
        with mock.patch("osprofiler.profiler.SLOW_QUERY", 0):
            sent = self._automatic(*[("select :a", {"a": "secret"})] * 12)
        spans = [p for p in sent if p["name"] == "db-start"]
        self.assertEqual(profiler.MAX_AUTOMATIC_QUERIES, len(spans))
        self.assertEqual({"statement": "select ?"}, spans[0]["info"]["db"])
        self.assertGreater(spans[0]["ago"], 0)
        self.assertEqual(sent[0]["trace_id"], spans[0]["parent_id"])
        self.assertEqual(12, sent[-1]["info"]["sql"]["count"])
        self.assertNotIn("secret", str(sent))

    def test_automatic_request_shows_a_failed_query_without_values(self):
        insert = ("insert into t (id) values (:a)", {"a": 987654})
        self.assertRaises(sa.exc.IntegrityError, self._automatic,
                          insert, insert)
        self.assertEqual(["wsgi-start", "db-start", "db-stop", "wsgi-stop"],
                         [p["name"] for p in self.payloads])
        self.assertIn("IntegrityError", self.payloads[2]["info"]["etype"])
        self.assertEqual(2, self.payloads[3]["info"]["sql"]["count"])
        self.assertNotIn("987654", str(self.payloads))

    def test_a_reused_connection_does_not_keep_the_listeners(self):
        profiler.init("key")
        self._run("select 1")
        profiler.clean()
        self.assertEqual([], self._run("select 1"))

    def test_failed_query_keeps_its_own_error(self):
        profiler.init("key")
        self.assertRaises(sa.exc.OperationalError, self._run, "select nope")
        self.assertEqual(["db-start", "db-stop"],
                         [p["name"] for p in self.payloads])
        self.assertIn("nope", self.payloads[1]["info"]["message"])
        self.assertEqual([], list(profiler.get()._name))

    def test_error_before_the_query_starts_closes_no_span(self):
        profiler.init("key")
        profiler.start("wsgi")
        with self.engine.connect() as conn:
            self.assertRaises(
                sa.exc.StatementError, conn.execute,
                sa.text("select :a"), {"b": 1})
        self.assertEqual(["wsgi"], list(profiler.get()._name))

    def test_wrap_session_adds_the_listeners_once(self):
        from sqlalchemy import orm
        profiler.init("key")
        engine = sa.create_engine("sqlite://")
        for _ in range(2):
            self.payloads.clear()
            with sqlalchemy.wrap_session(sa, orm.Session(engine)) as session:
                session.execute(sa.text("select 1"))
            self.assertEqual(2, len(self.payloads))


class AlwaysOnSqlExclusionTestCase(test.TestCase):
    """Always-on traces skip SQL spans; signed traces keep them."""

    def setUp(self):
        super().setUp()
        profiler.clean()
        self.addCleanup(profiler.clean)

    def test_signed_trace_still_records_sql(self):
        profiler.init("secret", base_id="b", parent_id="p")
        self.assertFalse(sqlalchemy._skip_sql())

    def test_always_on_trace_skips_sql(self):
        profiler.init(None, base_id="b", parent_id="p")
        self.assertTrue(sqlalchemy._skip_sql())

    def test_no_profiler_does_not_skip(self):
        # _skip_sql must be usable as a plain guard with no trace in flight
        self.assertFalse(sqlalchemy._skip_sql())

    def test_all_three_handlers_are_gated(self):
        # gating only the before-hook is the bug: one start, two stops
        profiler.init(None, base_id="b", parent_id="p")
        with mock.patch.object(profiler, "start") as start, \
                mock.patch.object(profiler, "stop") as stop:
            sqlalchemy._before_cursor_execute("sql")(
                mock.MagicMock(), 1, 2, 3, 4, 5)
            sqlalchemy._after_cursor_execute()(
                mock.MagicMock(), 1, 2, 3, 4, 5)
            ctx = mock.MagicMock()
            ctx.original_exception = Exception("boom")
            sqlalchemy.handle_error(ctx)
            self.assertEqual(0, start.call_count)
            self.assertEqual(0, stop.call_count)

    def test_span_stack_stays_balanced_across_skipped_queries(self):
        """The B3 regression, reproduced end to end on a real profiler.

        Gating only _before_cursor_execute left the stops unpaired: query 1's
        stop popped the WSGI span and query 2's stop raised IndexError out of
        profiler.stop() into the request.
        """
        p = profiler.init(None, base_id="b", parent_id="p")
        depth_at_init = len(p._trace_stack)

        with mock.patch.object(profiler, "notifier"):
            profiler.start("wsgi")
            before = sqlalchemy._before_cursor_execute("sql")
            after = sqlalchemy._after_cursor_execute()
            for _ in range(5):
                before(mock.MagicMock(), 1, 2, 3, 4, 5)
                after(mock.MagicMock(), 1, 2, 3, 4, 5)
            # the WSGI span is still the one on top, and stopping it works
            profiler.stop()

        self.assertEqual(depth_at_init, len(p._trace_stack))
        self.assertEqual(0, len(p._name))
