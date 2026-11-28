-- revoke_owned_sign_in: end the whole sign-in of one owned session, access tokens included, in one
-- script (spec section 12.5.2).
--
-- One script, so no refusal can leave the named session gone and a sibling out of a retry's reach:
-- a key ACL checks the declared KEYS before anything runs, and the named session leaves the
-- account's index last, so a call refused part-way still passes the ownership check when it is
-- repeated. Redis does not undo the writes of a script that stops part-way. The entry is written
-- after the removals: a server over its memory limit refuses a script whose first write adds data,
-- and then nothing of the sign-in would be removed.
--
-- KEYS[1] = sess:{subjectHash}  the account's session-index SET (already namespaced)
-- KEYS[2] = rt:{sessionHash}    the named refresh session
-- KEYS[3] = sd:{sessionHash}    its detail record
-- KEYS[4] = fam:{sid}           the family index SET of live session hashes
-- KEYS[5] = rvs:{sid}           the entry that refuses the sign-in's access tokens
-- ARGV[1] = rt:{sessionHash}    the named session's index member
-- ARGV[2] = the entry's lifetime in seconds
-- ARGV[3] = namespace
-- ARGV[4] = refresh prefix      "rt" (dashboard) or "prt" (platform)
-- ARGV[5] = detail prefix       "sd" (dashboard) or "psd" (platform)
--
-- Returns nil, writing nothing, when the account does not own the named session; otherwise the
-- hashes the family named.
local member = ARGV[1]
if redis.call('SISMEMBER', KEYS[1], member) == 0 then
    return false
end
local ns, rt, sd = ARGV[3], ARGV[4], ARGV[5]
local family = redis.call('SMEMBERS', KEYS[4])
for _, hash in ipairs(family) do
    local name = rt .. ':' .. hash
    if name ~= member then
        redis.call('DEL', ns .. ':' .. name)
        redis.call('DEL', ns .. ':' .. sd .. ':' .. hash)
        redis.call('SREM', KEYS[1], name)
    end
end
redis.call('DEL', KEYS[4])
redis.call('DEL', KEYS[2])
redis.call('DEL', KEYS[3])
redis.call('SET', KEYS[5], '1', 'EX', ARGV[2])
redis.call('SREM', KEYS[1], member)
return family
