local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"
local string = require "string"

description = [[
Checks whether an MQTT broker accepts anonymous connections.

The script sends a single MQTT 3.1.1 CONNECT packet with no user name and no
password (empty client identifier, clean-session flag set) and reads the return
code from the broker's CONNACK packet (MQTT 3.1.1, section 3.2.2.3). Return code
0 means the anonymous connection was accepted; 5 means "not authorized".

If the service does not answer with a valid CONNACK (not MQTT, silent, or
connection closed) the script returns nothing. Only MQTT 3.1.1 is supported;
MQTT 5 is left for future work.
]]

---
-- @usage
-- nmap -p 1883 --script mqtt-anon <target>
--
-- @output
-- PORT     STATE SERVICE
-- 1883/tcp open  mqtt
-- | mqtt-anon:
-- |   anonymous_allowed: true
-- |   return_code: 0
-- |_  meaning: Connection Accepted
--
-- @xmloutput
-- <elem key="anonymous_allowed">true</elem>
-- <elem key="return_code">0</elem>
-- <elem key="meaning">Connection Accepted</elem>

author = "Lab Nmap"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"safe", "auth"}

portrule = shortport.port_or_service(1883, "mqtt")

-- MQTT 3.1.1, bảng 3.1 – Connect Return code values
local MEANING = {
  [0] = "Connection Accepted",
  [1] = "Connection Refused, unacceptable protocol version",
  [2] = "Connection Refused, identifier rejected",
  [3] = "Connection Refused, Server unavailable",
  [4] = "Connection Refused, bad user name or password",
  [5] = "Connection Refused, not authorized",
}

-- Gói CONNECT (MQTT 3.1.1 §3.1): tên giao thức "MQTT", level 4,
-- cờ chỉ có clean session (0x02, không user/password), keep-alive 30 s,
-- payload là client ID rỗng.
local function connect_packet()
  local body = string.pack(">s2BBI2", "MQTT", 4, 0x02, 30) .. string.pack(">s2", "")
  -- Độ dài còn lại < 128 nên mã hóa bằng 1 byte.
  return string.pack("BB", 0x10, #body) .. body
end

action = function(host, port)
  local socket = nmap.new_socket()
  socket:set_timeout(5000)

  local status, err = socket:connect(host, port)
  if not status then
    stdnse.debug1("connect failed: %s", err)
    socket:close()
    return nil
  end

  status, err = socket:send(connect_packet())
  if not status then
    stdnse.debug1("send failed: %s", err)
    socket:close()
    return nil
  end

  local data
  status, data = socket:receive_bytes(4)
  socket:close()
  if not status or #data < 4 then
    stdnse.debug1("no CONNACK: %s", data)
    return nil
  end

  -- CONNACK: byte 1 = 0x20, byte 2 = độ dài còn lại (2), byte 3 = cờ, byte 4 = mã trả về
  local ptype, len, _, rc = string.unpack("BBBB", data)
  if ptype ~= 0x20 or len ~= 2 then
    stdnse.debug1("not a CONNACK (type 0x%02x, len %d)", ptype, len)
    return nil
  end

  local out = stdnse.output_table()
  out.anonymous_allowed = (rc == 0)
  out.return_code = rc
  out.meaning = MEANING[rc] or "Unknown return code"
  return out
end
