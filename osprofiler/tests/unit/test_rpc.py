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

import oslo_messaging
from oslo_messaging.rpc import dispatcher

from osprofiler import profiler
from osprofiler import rpc
from osprofiler.tests import test
from osprofiler import web

BASE_ID = "c73cb907-4ab2-48ea-91ed-c7a751021139"


class RpcTestCase(test.TestCase):

    def setUp(self):
        super().setUp()
        profiler.clean()
        web.enable("key", always_on=True)
        self.addCleanup(web.enable)
        self.addCleanup(profiler.clean)
        self.payloads = []
        for target, value in (("osprofiler.rpc._SEND", mock.Mock()),
                              ("osprofiler.rpc._DISPATCH", mock.Mock()),
                              ("osprofiler.profiler.notifier.notify",
                               self.payloads.append)):
            patch = mock.patch(target, value)
            patch.start()
            self.addCleanup(patch.stop)

    def _send(self, ctxt):
        rpc._send("transport", oslo_messaging.Target(topic="t"), ctxt,
                  {"method": "build"})
        return rpc._SEND.call_args.args[2]

    def _dispatch(self, ctxt, effect=None):
        seen = []

        def dispatch(*args):
            seen.append(profiler.get())
            if effect:
                raise effect

        rpc._DISPATCH.side_effect = dispatch
        try:
            rpc._dispatch("dispatcher", mock.Mock(
                ctxt=ctxt, message={"method": "build"}))
        except Exception as ex:
            self.assertIs(effect, ex)
        self.assertIsNone(profiler.get())
        return seen[0]

    def _names(self):
        return [p["name"] for p in self.payloads]

    def test_automatic_trace_crosses_as_a_traceparent_only(self):
        profiler.init(None, base_id=BASE_ID)
        original = {"user": "u", "trace_info": {"base_id": BASE_ID}}
        sent = self._send(original)
        self.assertEqual({"user", "traceparent"}, set(sent))
        self.assertIn("trace_info", original)
        self.assertEqual(["rpc.send-start", "rpc.send-stop"], self._names())

        received = self._dispatch(sent)
        self.assertTrue(received.always_on)
        self.assertEqual(BASE_ID, received.get_base_id())

    def test_signed_and_untraced_messages_are_left_alone(self):
        ctxt = {"trace_info": {"base_id": BASE_ID}}
        self.assertIs(ctxt, self._send(ctxt))
        profiler.init("key")
        self.assertIs(ctxt, self._send(ctxt))
        # the service's own serializer starts a signed trace, not this code
        self.assertIsNone(self._dispatch(ctxt))
        self.assertIsNone(self._dispatch({}))
        self.assertEqual([], self._names())

    def test_message_does_not_join_the_previous_trace(self):
        profiler.init("key", base_id="previous")
        self.assertIsNone(self._dispatch({}))

    def test_what_counts_as_a_failure(self):
        class Gone_Remote(Exception):
            pass

        ctxt = {"traceparent": "00-%s-%s-01" % ("a" * 32, "b" * 16)}
        for effect, failed in (
                (ValueError("boom"), True), (Gone_Remote("x"), False),
                (dispatcher.ExpectedException(), False)):
            if not failed and not isinstance(effect, Gone_Remote):
                effect.exc_info = (KeyError, KeyError("x"), None)
            self.payloads.clear()
            self._dispatch(ctxt, effect)
            self.assertEqual(failed, "etype" in self.payloads[1]["info"])


class MethodNameTestCase(test.TestCase):

    def test_names(self):
        for expected, message in (
                ("ping", {"method": "ping", "args": {"x": 1}}),
                ("ping", {"method": "ping"}),
                ("Service.get_by_host",
                 {"method": "object_class_action_versions",
                  "args": {"objname": "Service", "objmethod": "get_by_host",
                           "args": ["secret"]}}),
                ("Instance.save",
                 {"method": "object_action",
                  "args": {"objinst": {"nova_object.name": "Instance",
                                       "nova_object.data": {"a": "secret"}},
                           "objmethod": "save"}}),
                ("object_action.save",
                 {"method": "object_action",
                  "args": {"objinst": object(), "objmethod": "save"}})):
            self.assertEqual(expected, rpc._method(message))
