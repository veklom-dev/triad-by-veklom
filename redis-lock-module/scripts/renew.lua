-- KEYS[1] : lock key
-- ARGV[1] : owner (unique client identifier token)
-- ARGV[2] : TTL (time-to-live) in milliseconds to set
-- Returns 1 on success (renewed), 0 on failure (owner mismatch or expired)

local key = KEYS[1]
local owner = ARGV[1]
local ttl = tonumber(ARGV[2])

local current_owner = redis.call('GET', key)

if current_owner == owner then
    -- Extend lease with the new TTL
    redis.call('PEXPIRE', key, ttl)
    return 1
else
    -- Lock has expired or been claimed by someone else
    return 0
end
