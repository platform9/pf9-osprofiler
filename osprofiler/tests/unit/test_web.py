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
import uuid

import webob
from webob import response as webob_response

from osprofiler import _utils as utils
from osprofiler import profiler
from osprofiler.tests import test
from osprofiler import web


def dummy_app(environ, response):
    res = webob_response.Response()
    return res(environ, response)


class WebTestCase(test.TestCase):

    def setUp(self):
        super().setUp()
        profiler.clean()
        self.addCleanup(profiler.clean)

    def test_get_trace_id_headers_always_on_emits_traceparent_only(self):
        # precondition 5: an always-on trace has no signing key by definition.
        # This whole function used to be gated on hmac_key, so it emitted
        # nothing at all and an edge-minted trace died at the first HTTP hop.
        profiler.init(None, base_id="y", parent_id="z")
        headers = web.get_trace_id_headers()
        self.assertEqual(["traceparent"], sorted(headers.keys()))
        self.assertTrue(headers["traceparent"].startswith("00-"))

    def test_get_trace_id_headers_no_hmac_no_traceparent_at_root(self):
        # at the root of a trace get_id() == get_base_id(), so there is no
        # parent span to advertise and no traceparent is emitted
        profiler.init(None, base_id="y")
        self.assertEqual({}, web.get_trace_id_headers())

    def test_get_trace_id_headers(self):
        profiler.init("key", base_id="y", parent_id="z")
        headers = web.get_trace_id_headers()
        self.assertEqual(sorted(headers.keys()),
                         sorted(["X-Trace-Info", "X-Trace-HMAC",
                                 "traceparent"]))

        trace_info = utils.signed_unpack(headers["X-Trace-Info"],
                                         headers["X-Trace-HMAC"], ["key"])
        self.assertIn("hmac_key", trace_info)
        self.assertEqual("key", trace_info.pop("hmac_key"))
        self.assertEqual({"parent_id": "z", "base_id": "y"}, trace_info)
        # Verify traceparent format: 00-{trace_id}-{span_id}-{flags}
        self.assertTrue(headers["traceparent"].startswith("00-"))

    @mock.patch("osprofiler.profiler.get")
    def test_get_trace_id_headers_no_profiler(self, mock_get_profiler):
        mock_get_profiler.return_value = False
        headers = web.get_trace_id_headers()
        self.assertEqual(headers, {})


class WebMiddlewareTestCase(test.TestCase):
    def setUp(self):
        super().setUp()
        profiler.clean()
        # it's default state of _ENABLED param, so let's set it here
        web._ENABLED = None
        self.addCleanup(profiler.clean)

    def tearDown(self):
        web.enable()
        super().tearDown()

    def test_factory(self):
        mock_app = mock.MagicMock()
        local_conf = {"enabled": True, "hmac_keys": "123"}

        factory = web.WsgiMiddleware.factory(None, **local_conf)
        wsgi = factory(mock_app)

        self.assertEqual(wsgi.application, mock_app)
        self.assertEqual(wsgi.name, "wsgi")
        self.assertTrue(wsgi.enabled)
        self.assertEqual(wsgi.hmac_keys, [local_conf["hmac_keys"]])

    def _test_wsgi_middleware_with_invalid_trace(self, headers, hmac_key,
                                                 mock_profiler_init,
                                                 enabled=True):
        request = mock.MagicMock()
        request.get_response.return_value = "yeah!"
        request.headers = headers

        middleware = web.WsgiMiddleware("app", hmac_key, enabled=enabled)
        self.assertEqual("yeah!", middleware._traced(request))
        request.get_response.assert_called_once_with("app")
        self.assertEqual(0, mock_profiler_init.call_count)

    @mock.patch("osprofiler.web.profiler.init")
    def test_wsgi_middleware_disabled(self, mock_profiler_init):
        hmac_key = "secret"
        pack = utils.signed_pack({"base_id": "1", "parent_id": "2"}, hmac_key)
        headers = {
            "a": "1",
            "b": "2",
            "X-Trace-Info": pack[0],
            "X-Trace-HMAC": pack[1]
        }

        self._test_wsgi_middleware_with_invalid_trace(headers, hmac_key,
                                                      mock_profiler_init,
                                                      enabled=False)

    @mock.patch("osprofiler.web.profiler.init")
    def test_wsgi_middleware_no_trace(self, mock_profiler_init):
        headers = {
            "a": "1",
            "b": "2"
        }
        self._test_wsgi_middleware_with_invalid_trace(headers, "secret",
                                                      mock_profiler_init)

    @mock.patch("osprofiler.web.profiler.init")
    def test_wsgi_middleware_invalid_trace_headers(self, mock_profiler_init):
        headers = {
            "a": "1",
            "b": "2",
            "X-Trace-Info": "abbababababa",
            "X-Trace-HMAC": "abbababababa"
        }
        self._test_wsgi_middleware_with_invalid_trace(headers, "secret",
                                                      mock_profiler_init)

    @mock.patch("osprofiler.web.profiler.init")
    def test_wsgi_middleware_no_trace_hmac(self, mock_profiler_init):
        hmac_key = "secret"
        pack = utils.signed_pack({"base_id": "1", "parent_id": "2"}, hmac_key)
        headers = {
            "a": "1",
            "b": "2",
            "X-Trace-Info": pack[0]
        }
        self._test_wsgi_middleware_with_invalid_trace(headers, hmac_key,
                                                      mock_profiler_init)

    @mock.patch("osprofiler.web.profiler.init")
    def test_wsgi_middleware_invalid_hmac(self, mock_profiler_init):
        hmac_key = "secret"
        pack = utils.signed_pack({"base_id": "1", "parent_id": "2"}, hmac_key)
        headers = {
            "a": "1",
            "b": "2",
            "X-Trace-Info": pack[0],
            "X-Trace-HMAC": "not valid hmac"
        }
        self._test_wsgi_middleware_with_invalid_trace(headers, hmac_key,
                                                      mock_profiler_init)

    @mock.patch("osprofiler.web.profiler.init")
    def test_wsgi_middleware_invalid_trace_info(self, mock_profiler_init):
        hmac_key = "secret"
        pack = utils.signed_pack([{"base_id": "1"}, {"parent_id": "2"}],
                                 hmac_key)
        headers = {
            "a": "1",
            "b": "2",
            "X-Trace-Info": pack[0],
            "X-Trace-HMAC": pack[1]
        }
        self._test_wsgi_middleware_with_invalid_trace(headers, hmac_key,
                                                      mock_profiler_init)

    @mock.patch("osprofiler.web.profiler.init")
    def test_wsgi_middleware_key_passthrough(self, mock_profiler_init):
        hmac_key = "secret2"
        request = mock.MagicMock()
        request.get_response.return_value = resp = webob_response.Response()
        request.url = "someurl"
        request.host_url = "someurl"
        request.path = "path"
        request.query_string = "query"
        request.method = "method"
        request.scheme = "scheme"

        pack = utils.signed_pack({"base_id": "1", "parent_id": "2"}, hmac_key)

        request.headers = {
            "a": "1",
            "b": "2",
            "X-Trace-Info": pack[0],
            "X-Trace-HMAC": pack[1]
        }

        middleware = web.WsgiMiddleware("app", "secret1,%s" % hmac_key,
                                        enabled=True)
        self.assertEqual(resp, middleware._traced(request))
        mock_profiler_init.assert_called_once_with(hmac_key=hmac_key,
                                                   base_id="1",
                                                   parent_id="2")

    @mock.patch("osprofiler.web.profiler.init")
    def test_wsgi_middleware_key_passthrough2(self, mock_profiler_init):
        hmac_key = "secret1"
        request = mock.MagicMock()
        request.get_response.return_value = resp = webob_response.Response()
        request.url = "someurl"
        request.host_url = "someurl"
        request.path = "path"
        request.query_string = "query"
        request.method = "method"
        request.scheme = "scheme"

        pack = utils.signed_pack({"base_id": "1", "parent_id": "2"}, hmac_key)

        request.headers = {
            "a": "1",
            "b": "2",
            "X-Trace-Info": pack[0],
            "X-Trace-HMAC": pack[1]
        }

        middleware = web.WsgiMiddleware("app", "%s,secret2" % hmac_key,
                                        enabled=True)
        self.assertEqual(resp, middleware._traced(request))
        mock_profiler_init.assert_called_once_with(hmac_key=hmac_key,
                                                   base_id="1",
                                                   parent_id="2")

    @mock.patch("osprofiler.web.profiler.stop")
    @mock.patch("osprofiler.web.profiler.start")
    @mock.patch("osprofiler.web.profiler.init")
    def test_wsgi_middleware(self, mock_profiler_init, mock_start, mock_stop):
        hmac_key = "secret"
        request = mock.MagicMock()
        request.get_response.return_value = resp = webob_response.Response()
        request.url = "someurl"
        request.host_url = "someurl"
        request.path = "path"
        request.query_string = "query"
        request.method = "method"
        request.scheme = "scheme"

        pack = utils.signed_pack({"base_id": "1", "parent_id": "2"}, hmac_key)

        request.headers = {
            "a": "1",
            "b": "2",
            "X-Trace-Info": pack[0],
            "X-Trace-HMAC": pack[1]
        }

        request.environ = {"openstack.request_id": "req-1"}
        middleware = web.WsgiMiddleware("app", hmac_key, enabled=True)
        self.assertEqual(resp, middleware._traced(request))
        mock_profiler_init.assert_called_once_with(hmac_key=hmac_key,
                                                   base_id="1",
                                                   parent_id="2")
        expected_info = {
            "request": {
                "path": request.path,
                "query": request.query_string,
                "method": request.method,
                "scheme": request.scheme
            }
        }
        mock_start.assert_called_once_with("wsgi", info=expected_info)
        mock_stop.assert_called_once_with(info={
            "openstack": {"request_id": "req-1", "global_request_id": None},
            "http": {"status_code": 200}})

    @mock.patch("osprofiler.web.profiler.init")
    def test_wsgi_middleware_disable_via_python(self, mock_profiler_init):
        request = mock.MagicMock()
        request.get_response.return_value = resp = webob_response.Response()
        web.disable()
        middleware = web.WsgiMiddleware("app", "hmac_key", enabled=True)
        self.assertEqual(resp, middleware._traced(request))
        self.assertEqual(mock_profiler_init.call_count, 0)

    @mock.patch("osprofiler.web.profiler.init")
    def test_wsgi_middleware_enable_via_python(self, mock_profiler_init):
        request = mock.MagicMock()
        request.get_response.return_value = resp = webob_response.Response()
        request.url = "someurl"
        request.host_url = "someurl"
        request.path = "path"
        request.query_string = "query"
        request.method = "method"
        request.scheme = "scheme"
        hmac_key = "super_secret_key2"

        pack = utils.signed_pack({"base_id": "1", "parent_id": "2"}, hmac_key)
        request.headers = {
            "a": "1",
            "b": "2",
            "X-Trace-Info": pack[0],
            "X-Trace-HMAC": pack[1]
        }

        web.enable("super_secret_key1,super_secret_key2")
        middleware = web.WsgiMiddleware("app", enabled=True)
        self.assertEqual(resp, middleware._traced(request))
        mock_profiler_init.assert_called_once_with(hmac_key=hmac_key,
                                                   base_id="1",
                                                   parent_id="2")


class WebAlwaysOnTestCase(test.TestCase):
    """Edge-minted W3C traceparent, the always-on mode."""

    TRACE_ID = "c73cb9074ab248ea91edc7a751021139"
    SPAN_ID = "96baf078ed7dc974"
    BASE_ID = "c73cb907-4ab2-48ea-91ed-c7a751021139"

    def setUp(self):
        super().setUp()
        profiler.clean()
        web._ENABLED = None
        self.addCleanup(profiler.clean)

    def tearDown(self):
        web.enable()
        super().tearDown()

    def _request(self, headers):
        request = mock.MagicMock()
        self.resp = webob_response.Response()
        request.get_response.return_value = self.resp
        request.headers = headers
        request.environ = {"REQUEST_METHOD": "GET"}
        if "traceparent" in headers:
            request.environ["HTTP_TRACEPARENT"] = headers["traceparent"]
        request.path = "path"
        request.query_string = "query"
        request.method = "method"
        request.scheme = "scheme"
        return request

    def _traceparent(self, sampled=True):
        return "00-{}-{}-{}".format(self.TRACE_ID, self.SPAN_ID,
                                    "01" if sampled else "00")

    @mock.patch("osprofiler.web.profiler.init")
    def test_signed_base_id_survives_an_inbound_traceparent(self, mock_init):
        # PRECONDITION 1, the regression that matters most. The override used
        # to be unconditional, so the moment anything upstream minted a
        # traceparent every signed --os-profile trace had its base_id rewritten
        # per HTTP request and fragmented.
        hmac_key = "secret"
        pack = utils.signed_pack({"base_id": "signed-base",
                                  "parent_id": "signed-parent"}, hmac_key)
        request = self._request({
            "X-Trace-Info": pack[0],
            "X-Trace-HMAC": pack[1],
            "traceparent": self._traceparent(),
        })
        middleware = web.WsgiMiddleware("app", hmac_key, enabled=True,
                                        always_on=True)
        self.assertEqual(self.resp, middleware._traced(request))
        mock_init.assert_called_once_with(hmac_key=hmac_key,
                                          base_id="signed-base",
                                          parent_id="signed-parent")

    @mock.patch("osprofiler.web.profiler.init")
    def test_signed_trace_ignores_the_sampled_bit(self, mock_init):
        # precondition 4: sampled is consulted ONLY on the always-on path. A
        # signed request is always traced, even behind a not-sampled edge.
        hmac_key = "secret"
        pack = utils.signed_pack({"base_id": "b", "parent_id": "p"}, hmac_key)
        request = self._request({
            "X-Trace-Info": pack[0],
            "X-Trace-HMAC": pack[1],
            "traceparent": self._traceparent(sampled=False),
        })
        middleware = web.WsgiMiddleware("app", hmac_key, enabled=True,
                                        always_on=True)
        self.assertEqual(self.resp, middleware._traced(request))
        mock_init.assert_called_once_with(hmac_key=hmac_key, base_id="b",
                                          parent_id="p")

    @mock.patch("osprofiler.web.profiler.init")
    def test_traceparent_starts_a_trace_with_no_key(self, mock_init):
        request = self._request({"traceparent": self._traceparent()})
        middleware = web.WsgiMiddleware("app", None, enabled=True,
                                        always_on=True)
        self.assertEqual(self.resp, middleware._traced(request))
        mock_init.assert_called_once_with(hmac_key=None,
                                          base_id=self.BASE_ID,
                                          parent_id=self.SPAN_ID)

    @mock.patch("osprofiler.web.profiler.init")
    def test_not_sampled_traceparent_is_not_traced(self, mock_init):
        # precondition 4: without this the edge's TraceIdRatioBased reduces
        # nothing, because every request traces regardless of the flags byte
        request = self._request({"traceparent": self._traceparent(False)})
        middleware = web.WsgiMiddleware("app", None, enabled=True,
                                        always_on=True)
        self.assertEqual(self.resp, middleware._traced(request))
        self.assertEqual(0, mock_init.call_count)

    @mock.patch("osprofiler.web.profiler.init")
    def test_traceparent_ignored_when_always_on_is_off(self, mock_init):
        request = self._request({"traceparent": self._traceparent()})
        middleware = web.WsgiMiddleware("app", None, enabled=True)
        self.assertEqual(self.resp, middleware._traced(request))
        self.assertEqual(0, mock_init.call_count)

    @mock.patch("osprofiler.web.profiler.init")
    def test_malformed_traceparent_is_not_traced(self, mock_init):
        for bad in ("garbage", "00-short-{}-01".format(self.SPAN_ID),
                    "99-{}-{}-01".format(self.TRACE_ID, self.SPAN_ID)):
            mock_init.reset_mock()
            request = self._request({"traceparent": bad})
            middleware = web.WsgiMiddleware("app", None, enabled=True,
                                            always_on=True)
            self.assertEqual(self.resp, middleware._traced(request))
            self.assertEqual(0, mock_init.call_count, bad)

    def test_middleware_decision_wins_over_a_leaked_profiler(self):
        # precondition 7: profiler.init() is a no-op when the thread already
        # holds a profiler, and eventlet reuses greenthreads across requests,
        # so without the clean() this request would silently join the previous
        # request's trace.
        profiler.init(None, base_id="stale-base", parent_id="stale-parent")
        request = self._request({"traceparent": self._traceparent()})
        seen = {}

        def capture_start(name, info=None):
            seen["base_id"] = profiler.get().get_base_id()

        with mock.patch("osprofiler.web.profiler.start",
                        side_effect=capture_start), \
                mock.patch("osprofiler.web.profiler.stop"):
            middleware = web.WsgiMiddleware("app", None, enabled=True,
                                            always_on=True)
            middleware._traced(request)
        self.assertEqual(self.BASE_ID, seen["base_id"])


class WebPassThroughTestCase(test.TestCase):
    """What the middleware does before it builds a webob request."""

    def setUp(self):
        super().setUp()
        profiler.clean()
        web.enable("key", always_on=True)
        self.addCleanup(web.enable)
        self.addCleanup(profiler.clean)

    def _mode(self, method="GET", path="/servers", **environ):
        seen = []

        def app(environ, start_response):
            p = profiler.get()
            seen.append(p and (p.tags["osprofiler.mode"],
                               p.tags["entry.method"], p.get_base_id()))
            start_response("200 OK", [])
            return [b""]

        request = webob.Request.blank(path, method=method)
        request.environ.update(environ)
        request.get_response(web.WsgiMiddleware(app))
        self.assertIsNone(profiler.get())
        return seen[0]

    def test_read_without_a_trace_header_is_not_traced(self):
        with mock.patch.object(web.WsgiMiddleware, "_traced") as traced:
            self.assertIsNone(self._mode())
        traced.assert_not_called()

    def test_change_without_a_trace_header_starts_a_trace(self):
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            self.assertEqual(("auto", method), self._mode(method)[:2])

    def test_login_never_starts_a_trace(self):
        self.assertIsNone(self._mode("POST", "/v3/auth/tokens"))

    def test_edge_decides_when_it_sent_a_traceparent(self):
        ids = "00-{}-{}-".format("a" * 32, "b" * 16)
        self.assertEqual(str(uuid.UUID("a" * 32)),
                         self._mode(HTTP_TRACEPARENT=ids + "01")[2])
        for refused in (ids + "00", "garbage"):
            self.assertIsNone(self._mode("POST", HTTP_TRACEPARENT=refused))

    def test_nothing_automatic_when_always_on_is_off(self):
        web.enable("key")
        self.assertIsNone(self._mode("POST"))

    def test_signed_trace_wins(self):
        info, signature = utils.signed_pack({"base_id": "b"}, "key")
        self.assertEqual(("signed", "GET", "b"), self._mode(
            HTTP_X_TRACE_INFO=info.decode(), HTTP_X_TRACE_HMAC=signature))


class WebDisableTestCase(test.TestCase):

    def tearDown(self):
        # these two leave _ENABLED set globally, restore it so the flag does
        # not leak into whichever class runs next
        web._ENABLED = None
        super().tearDown()

    def test_disable(self):
        web.disable()
        self.assertFalse(web._ENABLED)

    def test_enabled(self):
        web.disable()
        web.enable()
        self.assertTrue(web._ENABLED)
