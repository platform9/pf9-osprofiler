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

import sys
import types
from unittest import mock

from osprofiler import profiler
from osprofiler import steps
from osprofiler.tests import test


class _Object:
    def __init__(self, **fields):
        self.__dict__.update(fields)

    def obj_attr_is_set(self, name):
        return name in self.__dict__

    def __getattr__(self, name):
        raise AssertionError("loaded %s from the database" % name)


class Instance(_Object):
    pass


class RequestSpec(_Object):
    pass


FLAVOR = _Object(name="m1", vcpus=2, memory_mb=16384, root_gb=20)


class StepsTestCase(test.TestCase):

    def setUp(self):
        super().setUp()
        self.addCleanup(profiler.clean)
        patcher = mock.patch("osprofiler.profiler.notifier.notify")
        self.notify = patcher.start()
        self.addCleanup(patcher.stop)

        class ComputeManager:
            result = "active"

            def _do_build_and_run_instance(self, context, instance,
                                           admin_password=None):
                if isinstance(self.result, Exception):
                    raise self.result
                return self.result

        self.manager = ComputeManager()
        module = types.SimpleNamespace(ComputeManager=ComputeManager)
        with mock.patch.dict(sys.modules, {"nova.compute.manager": module}):
            steps.enable()
            steps.enable()  # a second call must not wrap twice

    def _build(self, *args, **kwargs):
        return self.manager._do_build_and_run_instance(*args, **kwargs)

    def _sent(self):
        return [c.args[0] for c in self.notify.call_args_list]

    def test_untraced(self):
        self.assertEqual("active", self._build(None, Instance()))
        self.assertEqual([], self._sent())

    def test_build(self):
        profiler.init(None)
        self._build(None, instance=Instance(uuid="u", flavor=FLAVOR),
                    admin_password="hunter2")
        start, stop = self._sent()
        self.assertEqual("vm.build-start", start["name"])
        vm = start["info"]["vm"]
        self.assertEqual(("u", "m1", 16384),
                         (vm["uuid"], vm["flavor"], vm["memory_mb"]))
        self.assertEqual({"result": "active"}, stop["info"]["vm"])
        self.assertNotIn("etype", stop["info"])
        self.assertNotIn("hunter2", str(self._sent()))

    def test_failed_build_is_an_error(self):
        profiler.init(None)
        for result in ("failed", "rescheduled", "failed_by_policy"):
            self.manager.result = result
            self.assertEqual(result, self._build(None, Instance()))
            info = self._sent()[-1]["info"]
            self.assertEqual("build " + result, info["message"])
            self.assertTrue(info["etype"])

    def test_exception_passes_through(self):
        profiler.init(None)
        self.manager.result = ValueError("no disk")
        self.assertRaises(ValueError, self._build, None, Instance())
        self.assertEqual("no disk", self._sent()[-1]["info"]["message"])
        self.assertIsNone(profiler.get()._name[-1]
                          if profiler.get()._name else None)

    def test_unreadable_arguments_do_not_fail_the_work(self):
        profiler.init(None)
        broken = Instance()
        broken.obj_attr_is_set = mock.Mock(side_effect=RuntimeError)
        self.assertEqual("active", self._build(None, broken))
        self.assertEqual(2, len(self._sent()))

    def test_request_spec(self):
        spec = RequestSpec(flavor=FLAVOR, num_instances=3,
                           image=_Object(id="img"))
        fields = steps._vm_fields([None, spec])
        self.assertEqual((3, "img", 16384), (
            fields["count"], fields["image"], fields["memory_mb"]))
