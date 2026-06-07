from shadowsocks.lru_cache import LRUCache


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def advance(self, dt):
        self.t += dt


def test_set_get():
    c = LRUCache(timeout=10)
    c["a"] = 1
    assert c["a"] == 1
    assert len(c) == 1
    assert "a" in c


def test_expiry_via_sweep():
    clock = FakeClock()
    c = LRUCache(timeout=10, _now=clock)
    c["a"] = 1
    clock.advance(5)
    c.sweep()
    assert "a" in c          # not yet expired
    clock.advance(20)
    c.sweep()
    assert "a" not in c      # expired and swept


def test_access_resets_timer():
    clock = FakeClock()
    c = LRUCache(timeout=10, _now=clock)
    c["a"] = 1
    c["b"] = 2
    clock.advance(8)
    _ = c["b"]               # touch b
    clock.advance(5)         # a is 13s old, b is 5s old
    c.sweep()
    assert "a" not in c
    assert c["b"] == 2


def test_close_callback_fires_once_per_value():
    clock = FakeClock()
    closed = []
    c = LRUCache(timeout=1, close_callback=closed.append, _now=clock)
    c["a"] = "value-a"
    c["b"] = "value-b"
    clock.advance(5)
    c.sweep()
    assert sorted(closed) == ["value-a", "value-b"]
    assert len(c) == 0


def test_same_second_accesses_dont_grow_bookkeeping():
    clock = FakeClock()
    c = LRUCache(timeout=10, _now=clock)
    c["a"] = 1                       # one visit recorded
    for _ in range(100):
        _ = c["a"]                   # same second -> no new bookkeeping
    assert len(c._last_visits) == 1
    clock.advance(1)                 # cross a second boundary
    _ = c["a"]
    assert len(c._last_visits) == 2
    # last-access time still tracked precisely, so it isn't wrongly swept
    clock.advance(5)
    c.sweep()
    assert c["a"] == 1


def test_delete_and_iter():
    c = LRUCache(timeout=10)
    c["a"] = 1
    c["b"] = 2
    del c["a"]
    assert "a" not in c
    assert set(iter(c)) == {"b"}
