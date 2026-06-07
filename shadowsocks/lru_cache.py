#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# Copyright 2015 clowwindy
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

from __future__ import annotations

import collections
import collections.abc
import logging
import time
from typing import Callable, Optional

# This LRUCache is optimized for concurrency, not QPS.
# n: concurrency, keys stored in the cache
# m: visits not timed out, proportional to QPS * timeout
# get & set are O(1), not O(n), so we can support very large n.


class LRUCache(collections.abc.MutableMapping):
    """A least-recently-used cache that expires entries after ``timeout``.

    This class is not thread safe. ``_now`` is injectable for testing.
    """

    def __init__(self, timeout: float = 60,
                 close_callback: Optional[Callable] = None,
                 *args, _now: Callable[[], float] = time.time, **kwargs):
        self.timeout = timeout
        self.close_callback = close_callback
        self._now = _now
        self._store: dict = {}
        self._time_to_keys: dict = collections.defaultdict(list)
        self._keys_to_last_time: dict = {}
        self._last_visits: collections.deque = collections.deque()
        self._closed_values: set = set()
        self.update(dict(*args, **kwargs))

    def _record_visit(self, key, t: float) -> None:
        # Only push a fresh bookkeeping entry when the key's last-recorded
        # *second* changes; sweep() re-checks _keys_to_last_time before
        # evicting, so the per-second buckets are just a coarse scan list.
        # This keeps growth at O(distinct keys x active seconds), not
        # O(accesses), under high QPS.
        last = self._keys_to_last_time.get(key)
        self._keys_to_last_time[key] = t
        if last is None or int(t) != int(last):
            self._time_to_keys[t].append(key)
            self._last_visits.append(t)

    def __getitem__(self, key):
        value = self._store[key]
        self._record_visit(key, self._now())
        return value

    def __setitem__(self, key, value):
        self._store[key] = value
        self._record_visit(key, self._now())

    def __delitem__(self, key):
        del self._store[key]
        del self._keys_to_last_time[key]

    def __iter__(self):
        return iter(self._store)

    def __len__(self) -> int:
        return len(self._store)

    def sweep(self) -> None:
        now = self._now()
        c = 0
        while len(self._last_visits) > 0:
            least = self._last_visits[0]
            if now - least <= self.timeout:
                break
            self._last_visits.popleft()
            for key in self._time_to_keys[least]:
                if key in self._store:
                    if now - self._keys_to_last_time[key] > self.timeout:
                        if self.close_callback is not None:
                            value = self._store[key]
                            if value not in self._closed_values:
                                self.close_callback(value)
                                self._closed_values.add(value)
                        del self._store[key]
                        del self._keys_to_last_time[key]
                        c += 1
            del self._time_to_keys[least]
        if c:
            self._closed_values.clear()
            logging.debug("%d keys swept", c)
