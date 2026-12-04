-- set_revocation: write an entry that revokes, on a server at its memory limit too.
--
-- KEYS[1] = the entry (already namespaced)
-- ARGV[1] = its value
-- ARGV[2] = its lifetime, in seconds
--
-- Redis refuses a script at its first write that may take memory, and only there: once a write
-- has run, the rest of the script runs (Redis docs, "Execution under low memory conditions").
-- EXPIRE is a write Redis does not refuse for memory, and goes first, so the SET after it is not
-- refused under `noeviction`. On an absent key EXPIRE does nothing. Change it together with
-- nest-auth's SET_REVOCATION_LUA.
redis.call('EXPIRE', KEYS[1], ARGV[2])
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
