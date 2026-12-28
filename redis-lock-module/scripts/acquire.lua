-- KEYS[1] : lock key
-- ARGV[1] : owner (unique client identifier token)
-- ARGV[2] : TTL (time-to-live) in milliseconds
-- Returns 1 on success (acquired/re-entered), 0 on failure (occupied by someone else)

local key = KEYS[1]
local owner = ARGV[1]
local ttl = tonumber(ARGV[2])

local current_owner = redis.call('GET', key)

if not current_owner then
    -- Lock is free, let's claim it
    redis.call('SET', key, owner, 'PX', ttl)
    return 1
elseif current_owner == owner then
    -- Lock already owned by this client, extend TTL (supports robust lock reentrancy)
    redis.call('PEXPIRE', key, ttl)
    return 1
else
    -- Lock is occupied by another process
    return 0
end
