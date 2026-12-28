-- KEYS[1] : lock key
-- ARGV[1] : owner (unique client identifier token)
-- Returns 1 on success (released and deleted), 0 on failure (no lock exists or owner mismatch)

local key = KEYS[1]
local owner = ARGV[1]

local current_owner = redis.call('GET', key)

if current_owner == owner then
    -- Atomically delete the lock key
    return redis.call('DEL', key)
else
    -- Does not exist or belongs to another process
    return 0
end
