# Copyright 2016 Mirantis Inc.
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

import functools
import json
import logging

from osprofiler import _utils as utils
from osprofiler import notifier
from osprofiler import requests
from osprofiler import rpc
from osprofiler import steps
from osprofiler import web

LOG = logging.getLogger(__name__)


# pf9 start: tee every payload to the DEBUG log so a policy decision known
# only at stop time is visible without a separate trace backend
def _log_and_notify(real_notifier, payload):
    if (LOG.isEnabledFor(logging.DEBUG)
            and payload.get("tags", {}).get("osprofiler.mode") != "auto"):
        try:
            LOG.debug("osprofiler_trace %s", utils.redact(
                json.dumps(payload, default=str)))
        except Exception:
            LOG.exception("Failed to log osprofiler payload")
    try:
        real_notifier(payload)
    except Exception:
        # a tracing fault must never fail the request being traced
        LOG.exception("Failed to record an osprofiler span")
# pf9 end


def init_from_conf(conf, context, project, service, host, **kwargs):
    """Initialize notifier from service configuration

    :param conf: service configuration
    :param context: request context
    :param project: project name (keystone, cinder etc.)
    :param service: service name that will be profiled
    :param host: hostname or host IP address that the service will be
                 running on.
    :param kwargs: other arguments for notifier creation
    """
    connection_str = conf.profiler.connection_string
    _notifier = notifier.create(
        connection_str,
        context=context,
        project=project,
        service=service,
        host=host,
        conf=conf,
        **kwargs)
    notifier.set(functools.partial(_log_and_notify, _notifier))
    web.enable(hmac_keys=conf.profiler.hmac_keys,
               always_on=conf.profiler.always_on,
               always_on_sql=conf.profiler.always_on_sql)
    rpc.enable()
    steps.enable()
    # pf9: says which copy runs, because an overlay can shadow the image's own
    LOG.info("osprofiler loaded from %s, always_on=%s, always_on_sql=%s",
             __file__, conf.profiler.always_on, conf.profiler.always_on_sql)
    if conf.profiler.trace_requests:
        requests.enable()
