-- Masks personal data and one-time secrets in every log line BEFORE it is written anywhere.
--   /portal/t/<token>   the candidate's one-time link token         -> /portal/t/***
--   e-mail addresses                                               -> <email>
--   10-digit phone numbers (not part of a longer number)           -> <phone>
-- The patterns are Lua patterns (not regular expressions). A line that has none of these passes through unchanged.
function mask(tag, timestamp, record)
  local line = record["log"]
  if type(line) ~= "string" then
    return 0, timestamp, record            -- nothing to mask
  end
  local masked = line
  masked = masked:gsub("/portal/t/[^%s/?\"'&#]+", "/portal/t/***")
  masked = masked:gsub("[%w%._%%%+%-]+@[%w%.%-]+%.%a+", "<email>")
  masked = masked:gsub("%f[%d]%d%d%d%d%d%d%d%d%d%d%f[%D]", "<phone>")
  if masked == line then
    return 0, timestamp, record
  end
  record["log"] = masked
  return 1, timestamp, record
end
