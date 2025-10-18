-- 원자적 세션 제한 Lua 스크립트
-- Phase 2: 동시성 안전한 세션 제한 구현
--
-- KEYS[1]: 세션 인덱스 키 (예: "spring:session:index:PRINCIPAL_NAME_INDEX_NAME:tenant1:alice")
-- ARGV[1]: 최대 세션 수
-- ARGV[2]: 현재 세션 ID
--
-- 반환값:
--   -1: 현재 세션이 거부됨 (제한 초과)
--    0: 제한 내, 제거된 세션 없음
--   >0: 제거된 세션 수

local indexKey = KEYS[1]
local maxSessions = tonumber(ARGV[1])
local currentSessionId = ARGV[2]

-- 1. 현재 세션 인덱스에서 모든 세션 가져오기
local allSessionIds = redis.call('SMEMBERS', indexKey)

if not allSessionIds or #allSessionIds == 0 then
    -- 세션이 없으면 허용
    return 0
end

-- 2. 현재 세션이 이미 등록되어 있는지 확인
local currentIsRegistered = false
for _, sessionId in ipairs(allSessionIds) do
    if sessionId == currentSessionId then
        currentIsRegistered = true
        break
    end
end

-- 3. 예상 세션 수 계산
local expectedSize = #allSessionIds
if not currentIsRegistered then
    expectedSize = expectedSize + 1
end

-- 4. 제한 이내면 그대로 허용
if expectedSize <= maxSessions then
    return 0
end

-- 5. 제한 초과: 제거할 세션 수 계산
local sessionsToRemove = expectedSize - maxSessions

-- 6. 각 세션의 마지막 접근 시간 수집
local sessionInfos = {}
for _, sessionId in ipairs(allSessionIds) do
    if sessionId ~= currentSessionId then
        local sessionKey = 'spring:session:sessions:' .. sessionId

        -- 세션 데이터 존재 여부 확인
        local exists = redis.call('EXISTS', sessionKey)
        if exists == 1 then
            -- 마지막 접근 시간 가져오기
            local lastAccessedTime = redis.call('HGET', sessionKey, 'lastAccessedTime')

            if lastAccessedTime then
                table.insert(sessionInfos, {
                    sessionId = sessionId,
                    lastAccessedTime = tonumber(lastAccessedTime)
                })
            end
        else
            -- 세션 데이터가 없으면 인덱스에서도 제거
            redis.call('SREM', indexKey, sessionId)
            sessionsToRemove = sessionsToRemove - 1
        end
    end
end

-- 7. 마지막 접근 시간으로 정렬 (오래된 것부터)
table.sort(sessionInfos, function(a, b)
    return a.lastAccessedTime < b.lastAccessedTime
end)

-- 8. 가장 오래된 세션부터 제거
local removedCount = 0
for i = 1, math.min(sessionsToRemove, #sessionInfos) do
    local sessionId = sessionInfos[i].sessionId
    local sessionKey = 'spring:session:sessions:' .. sessionId

    -- 세션 데이터 삭제
    redis.call('DEL', sessionKey)

    -- 인덱스에서 제거
    redis.call('SREM', indexKey, sessionId)

    removedCount = removedCount + 1
end

-- 9. 여전히 제한을 초과하면 현재 세션 거부
if removedCount < sessionsToRemove then
    return -1
end

return removedCount
