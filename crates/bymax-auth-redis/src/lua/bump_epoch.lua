-- bump_epoch: advance a token epoch and renew its lifetime, on a server at its memory limit too.
--
-- KEYS[1] = the epoch key (already namespaced), `ep:` or `pep:`
-- ARGV[1] = its lifetime, in seconds
--
-- Returns the new epoch. The opening EXPIRE is a write Redis does not refuse for memory, so the INCR after it is not refused
-- under `noeviction` (see set_revocation.lua); the closing EXPIRE applies the lifetime to an epoch
-- the INCR has just created. Change it together with nest-auth's BUMP_EPOCH_LUA.
redis.call('EXPIRE', KEYS[1], ARGV[1])
local v = redis.call('INCR', KEYS[1])
redis.call('EXPIRE', KEYS[1], ARGV[1])
return v
