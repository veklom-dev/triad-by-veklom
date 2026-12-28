-- KEYS[1] : lock key
-- Returns table/array list format:
--   Index 1: Owner Client ID (string or false/nil if not locked)
--   Index 2: TTL remaining in milliseconds (-2 if key missing, -1 if no TTL, otherwise actual ms)

local key = KEYS[1]
local owner = redis.call('GET', key)

if owner then
    local ttl = redis.call('PTTL', key)
    return { owner, ttl }
else
    return { false, -2 }
end
