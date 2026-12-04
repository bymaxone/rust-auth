-- brute_force_incr: fixed-window failure counter (spec section 12.5.3). Guarantees the
-- lockout window starts at the FIRST failure and never slides forward, defeating the
-- "one attempt just before expiry" evasion.
--
-- KEYS[1] = lf:{hmac(tenant:email)}
-- ARGV[1] = window TTL in seconds
--
-- Returns the new counter value. The TTL is set only on the 0->1 transition; subsequent
-- failures never extend it. A counter that exists with no TTL is given the window.
--
-- The opening PEXPIRE rewrites the TTL the key already has (the window when it has none) and
-- does nothing on an absent key. It is a write Redis does not refuse for memory, so the INCR
-- after it is not refused under `noeviction` and the failure is counted (section 12.5.12).
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
    ttl = tonumber(ARGV[1]) * 1000
end
redis.call('PEXPIRE', KEYS[1], ttl)
local count = redis.call('INCR', KEYS[1])
if count == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return count
