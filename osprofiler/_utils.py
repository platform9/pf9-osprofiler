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

import base64
import hashlib
import hmac
import json
import os
import re
import string
import uuid

from oslo_utils import uuidutils


def split(text, strip=True):
    """Splits a comma separated text blob into its components.

    Does nothing if already a list or tuple.
    """
    if isinstance(text, (tuple, list)):
        return text
    if not isinstance(text, str):
        raise TypeError(
            "Unknown how to split '{}': {}".format(text, type(text)))
    if strip:
        return [t.strip() for t in text.split(",") if t.strip()]
    else:
        return text.split(",")


def binary_encode(text, encoding="utf-8"):
    """Converts a string of into a binary type using given encoding.

    Does nothing if text not unicode string.
    """
    if isinstance(text, bytes):
        return text
    elif isinstance(text, str):
        return text.encode(encoding)
    else:
        raise TypeError("Expected binary or string type")


def binary_decode(data, encoding="utf-8"):
    """Converts a binary type into a text type using given encoding.

    Does nothing if data is already unicode string.
    """
    if isinstance(data, bytes):
        return data.decode(encoding)
    elif isinstance(data, str):
        return data
    else:
        raise TypeError("Expected binary or string type")


def generate_hmac(data, hmac_key, digestmod=hashlib.sha1):
    """Generate a hmac using a known key given the provided content."""
    h = hmac.new(binary_encode(hmac_key), digestmod=digestmod)
    h.update(binary_encode(data))
    return h.hexdigest()


def signed_pack(data, hmac_key):
    """Pack and sign data with hmac_key."""
    raw_data = base64.urlsafe_b64encode(binary_encode(json.dumps(data)))

    # NOTE(boris-42): Don't generate_hmac if there is no hmac_key, mostly
    #                 security reason, we shouldn't allow to use WsgiMiddleware
    #                 without hmac_key, cause everybody will be able to trigger
    #                 profiler and organize DDOS.
    return raw_data, generate_hmac(raw_data, hmac_key) if hmac_key else None


def signed_unpack(data, hmac_data, hmac_keys):
    """Unpack data and check that it was signed with hmac_key.

    :param data: json string that was singed_packed.
    :param hmac_data: hmac data that was generated from json by hmac_key on
                      user side
    :param hmac_keys: server side hmac_keys, one of these should be the same
                      as user used to sign with

    :returns: None in case of something wrong, Object in case of everything OK.
    """
    # NOTE(boris-42): For security reason, if there is no hmac_data or
    #                 hmac_keys we don't trust data => return None.
    if not (hmac_keys and hmac_data):
        return None
    hmac_data = hmac_data.strip()
    if not hmac_data:
        return None
    # pf9: osprofiler 4.5 and later sign with SHA256. Accept both, and keep
    # signing with SHA1 until every service and host accepts SHA256.
    digestmod = hashlib.sha256 if len(hmac_data) == 64 else hashlib.sha1
    for hmac_key in hmac_keys:
        try:
            user_hmac_data = generate_hmac(data, hmac_key, digestmod)
        except Exception:  # nosec
            pass
        else:
            if hmac.compare_digest(hmac_data, user_hmac_data):
                try:
                    contents = json.loads(
                        binary_decode(base64.urlsafe_b64decode(data)))
                    contents["hmac_key"] = hmac_key
                    return contents
                except Exception:
                    return None
    return None


def itersubclasses(cls, _seen=None):
    """Generator over all subclasses of a given class in depth first order."""

    _seen = _seen or set()
    try:
        subs = cls.__subclasses__()
    except TypeError:   # fails only when cls is type
        subs = cls.__subclasses__(cls)
    for sub in subs:
        if sub not in _seen:
            _seen.add(sub)
            yield sub
            for sub in itersubclasses(sub, _seen):
                yield sub


def import_modules_from_package(package):
    """Import modules from package and append into sys.modules

    :param: package - Full package name. For example: rally.deploy.engines
    """
    path = [os.path.dirname(__file__), ".."] + package.split(".")
    path = os.path.join(*path)
    for root, dirs, files in os.walk(path):
        for filename in files:
            if filename.startswith("__") or not filename.endswith(".py"):
                continue
            new_package = ".".join(root.split(os.sep)).split("....")[1]
            module_name = "{}.{}".format(new_package, filename[:-3])
            __import__(module_name)


# pf9 start: shorten_id for W3C traceparent span IDs
def shorten_id(span_id):
    """Convert from uuid4 to 64 bit id for OpenTracing

    Handles W3C traceparent 16-char span IDs and osprofiler UUIDs.

    :param span_id: Span ID in any supported format
    :returns: 64-bit integer span ID
    """
    int64_max = (1 << 64) - 1
    if isinstance(span_id, int):
        return span_id & int64_max
    if isinstance(span_id, str):
        hex_id = span_id.replace("-", "")
        if len(hex_id) in (16, 32):
            try:
                return int(hex_id, 16) & int64_max
            except ValueError:
                pass
    try:
        return uuid.UUID(span_id).int & int64_max
    except ValueError:
        return shorten_id(uuidutils.generate_uuid())
# pf9 end


def uuid_to_int128(span_uuid):
    """Convert from uuid4 to 128 bit id for OpenTracing"""
    if isinstance(span_uuid, int):
        return span_uuid
    try:
        span_int = uuid.UUID(span_uuid).int
    except ValueError:
        # Return a new short id for this
        span_int = uuid_to_int128(uuidutils.generate_uuid())
    return span_int


# pf9 start: mask secrets in traced args, kwargs and results (reprs), e.g.
# nova's admin_password kwarg, before they leave the process. Keys match
# on an ASCII-lowered copy (same offsets): re's (?i) is ~20x slower
_SECRET_RE = re.compile(
    r"""((?:password|passwd|adminpass|admin_pass|new_pass|passphrase|token"""
    r"""|secret|private_key|credential|auth_key)"""
    r"""[\w-]{0,40}\\?['"]?\s*[:=]\s*)"""
    r"""(\\"(?:[^"\\]|\\[^"])*\\"|"""
    r"""'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|[^\s,)}\]{[(]+)""")
_URL_CRED_RE = re.compile(r"""(://[^:/@\s'"]+:)[^@\s'"]+@""")
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def redact(text, limit=None):
    """Mask secret values; limit first truncates (the span attribute cap)."""
    if not isinstance(text, str):
        return text
    text = text[:limit]
    out, pos = [], 0
    for m in _SECRET_RE.finditer(text.translate(_ASCII_LOWER)):
        q = text[m.start(2)]
        q = q if q in "'\"" else ""
        out += (text[pos:m.end(1)], q, "***", q)
        pos = m.end(2)
    out.append(text[pos:])
    return _URL_CRED_RE.sub(r"\1***@", "".join(out))
# pf9 end
