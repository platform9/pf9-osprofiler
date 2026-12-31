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

"""Spans for slow work that is neither an HTTP request nor an RPC call.

nova-compute builds a VM in a thread of its own, after the RPC call that asked
for it has returned, and most of that time goes into disks, helper processes
and libvirt. Without these spans a trace shows empty stretches there.
"""

import functools
import itertools
import sys

from oslo_utils import reflection

from osprofiler import profiler


_LIBVIRT = "nova.virt.libvirt.driver"

# (module, class, method, span name)
_STEPS = (
    ("nova.conductor.manager", "ComputeTaskManager", "_schedule_instances",
     "vm.schedule"),
    ("nova.compute.manager", "ComputeManager", "_do_build_and_run_instance",
     "vm.build"),
    ("nova.compute.manager", "ComputeManager", "_delete_instance",
     "vm.delete"),
    (_LIBVIRT, "LibvirtDriver", "spawn", "libvirt.spawn"),
    (_LIBVIRT, "LibvirtDriver", "_create_image", "libvirt.create_disk"),
    (_LIBVIRT, "LibvirtDriver", "_get_guest_xml", "libvirt.guest_xml"),
    (_LIBVIRT, "LibvirtDriver", "_create_guest", "libvirt.start_guest"),
    (_LIBVIRT, "LibvirtDriver", "destroy", "libvirt.destroy"),
    (_LIBVIRT, "LibvirtDriver", "attach_volume", "libvirt.attach_volume"),
    (_LIBVIRT, "LibvirtDriver", "detach_volume", "libvirt.detach_volume"),
    (_LIBVIRT, "LibvirtDriver", "snapshot", "libvirt.snapshot"),
    ("oslo_privsep.priv_context", "PrivContext", "start", "privsep.start"),
)


def _get(obj, name):
    """A field of a nova object, or None. Never loads one that is not set."""
    if obj is None or not obj.obj_attr_is_set(name):
        return None
    return getattr(obj, name)


def _vm_fields(args):
    """What was asked for, from the nova Instance or RequestSpec in args.

    Only the fields named here. The request itself is never recorded, because
    it can hold an admin password, user data and files.
    """
    for obj in args:
        kind = type(obj).__name__
        if kind not in ("Instance", "RequestSpec"):
            continue
        flavor = _get(obj, "flavor")
        fields = {"flavor": _get(flavor, "name"),
                  "vcpus": _get(flavor, "vcpus"),
                  "memory_mb": _get(flavor, "memory_mb"),
                  "root_gb": _get(flavor, "root_gb"),
                  "availability_zone": _get(obj, "availability_zone")}
        if kind == "Instance":
            fields.update(uuid=_get(obj, "uuid"),
                          image=_get(obj, "image_ref"))
        else:
            fields.update(count=_get(obj, "num_instances"),
                          image=_get(_get(obj, "image"), "id"))
        return fields
    return {}


def _traced(func, name):
    @functools.wraps(func)
    def step(*args, **kwargs):
        p = profiler.get()
        if p is None:
            return func(*args, **kwargs)
        info = {}
        if name.startswith("vm."):
            try:
                info["vm"] = _vm_fields(
                    itertools.chain(args, kwargs.values()))
            except Exception:  # nosec: tracing must not fail the work
                pass
        p.start(name, info=info)
        stop_info = {}
        try:
            result = func(*args, **kwargs)
            # nova returns the outcome of a build and does not raise
            if name == "vm.build" and isinstance(result, str):
                stop_info["vm"] = {"result": result}
                if result != "active":
                    stop_info.update(etype="build", message="build " + result)
            return result
        except BaseException as ex:
            stop_info = {"etype": reflection.get_class_name(ex),
                         "message": str(ex)}
            raise
        finally:
            p.stop(info=stop_info)
    step._osprofiler_step = True
    return step


def enable():
    """Trace the steps whose module this service has loaded."""
    for module, cls, method, name in _STEPS:
        cls = getattr(sys.modules.get(module), cls, None)
        func = getattr(cls, method, None)
        if func and not hasattr(func, "_osprofiler_step"):
            setattr(cls, method, _traced(func, name))
