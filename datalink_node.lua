-- ================================================================
-- STORM WORKS SECURE DATALINK PROTOCOL  (eLISC v1.0)
-- Unified Node Script — place this on every datalink microcontroller
--
-- WIRING GUIDE (microcontroller composite channels):
-- ┌─ INPUTS ──────────────────────────────────────────────┐
-- │  n[1]      Node ID          (1–253, unique per node)  │
-- │  n[2]      Shared Secret    (same value on both ends) │
-- │  n[3]      Target Node ID   (0 = accept any peer)     │
-- │  n[4–12]   TX Payload       (9 data slots)            │
-- │  n[13–27]  Radio RX Data    ← radio receiver output   │
-- │  b[1]      Send Trigger     (rising edge sends)       │
-- │  b[2]      Reset            (drops & re-beacons)      │
-- └───────────────────────────────────────────────────────┘
-- ┌─ OUTPUTS ─────────────────────────────────────────────┐
-- │  n[1–15]   Radio TX Data    → radio transmitter input  │
-- │  n[16–24]  RX Payload       (9 received data slots)   │
-- │  b[1]      Connected        (true while linked)       │
-- │  b[2]      Data Received    (1-tick pulse on new data) │
-- └───────────────────────────────────────────────────────┘
--
-- QUICK START:
--   1. Place microcontroller, attach radio TX + RX composites
--   2. Wire number inputs: slot 1 = ID, slot 2 = key, slot 3 = target
--   3. Power on — node auto-beacons and connects to its target
--   4. Attach 1×1 monitor to the video output for live status
-- ================================================================

-- ── Packet type constants ──────────────────────────────────────
local PKT_BEACON = 1   -- broadcast "I'm here"
local PKT_HELLO  = 2   -- responder: "I see you, here's my token"
local PKT_ACK    = 3   -- initiator: "session established"
local PKT_DATA   = 4   -- encrypted payload
local PKT_CLOSE  = 5   -- graceful disconnect

-- ── State machine constants ────────────────────────────────────
local S_IDLE      = 0
local S_BEACON    = 1
local S_HANDSHAKE = 2
local S_CONNECTED = 3

-- ── Node state ─────────────────────────────────────────────────
local nd = {
    id          = 0,
    secret      = 0,
    target      = 0,
    state       = S_IDLE,
    sess_key    = 0,
    seq_out     = 0,
    seq_in      = -1,
    tick        = 0,
    last_beacon = -999,
    timeout     = 0,
    send_held   = false,
    prev_reset  = false,
    rx_fresh    = false,
}

-- ── Display state ──────────────────────────────────────────────
local dp = { label = "INIT", r = 80, g = 80, b = 80 }

-- ──────────────────────────────────────────────────────────────
-- CRYPTO PRIMITIVES
-- All "encryption" is a deterministic stream derived from the
-- shared secret so that raw composite values are opaque to
-- anyone who doesn't know the key.
-- ──────────────────────────────────────────────────────────────

-- Linear congruential generator — integer seed → next integer
local function lcg(s)
    return (s * 1664525 + 1013904223) % 2147483648
end

-- Generate a float keystream value for position (key, seq, slot)
local function ks(key, seq, slot)
    local h = lcg(lcg(math.floor(key)) + math.floor(seq) * 31 + slot)
    return (h % 100000) / 100000.0  -- 0.0 – 0.99999
end

local function encrypt(v, key, seq, slot)
    return v + ks(key, seq, slot) * 1e6
end

local function decrypt(v, key, seq, slot)
    return v - ks(key, seq, slot) * 1e6
end

-- Simple additive checksum over first 14 packet slots
local function chk(p)
    local s = 0
    for i = 1, 14 do s = s + (p[i] or 0) end
    return s % 99991
end

-- ──────────────────────────────────────────────────────────────
-- PACKET HELPERS
-- ──────────────────────────────────────────────────────────────

local function make_packet(ptype, src, dst, token, seq, payload, key)
    local p = {}
    p[1] = ptype
    p[2] = src
    p[3] = dst
    p[4] = token
    p[5] = seq
    for i = 1, 9 do
        local v = payload and (payload[i] or 0) or 0
        p[5 + i] = (key ~= 0) and encrypt(v, key, seq, i) or v
    end
    p[15] = chk(p)
    return p
end

local function tx(p)
    for i = 1, 15 do output.setNumber(i, p[i] or 0) end
end

local function rx()
    local p = {}
    for i = 1, 15 do p[i] = input.getNumber(12 + i) end  -- slots 13–27
    return p
end

local function valid(p)
    return math.abs((p[15] or 0) - chk(p)) < 0.5
end

local function unpack_payload(p, key)
    local d, seq = {}, p[5]
    for i = 1, 9 do
        d[i] = (key ~= 0) and decrypt(p[5 + i], key, seq, i) or p[5 + i]
    end
    return d
end

-- ──────────────────────────────────────────────────────────────
-- STATUS DISPLAY HELPER
-- ──────────────────────────────────────────────────────────────

local function set_dp(label, r, g, b)
    dp.label = label
    dp.r, dp.g, dp.b = r, g, b
end

-- ──────────────────────────────────────────────────────────────
-- MAIN TICK
-- ──────────────────────────────────────────────────────────────

function onTick()
    nd.tick = nd.tick + 1

    -- Read config (live — change inputs any time)
    local cfg_id  = math.max(1, math.min(253, math.floor(input.getNumber(1) + 0.5)))
    local cfg_key = input.getNumber(2)
    local cfg_tgt = math.floor(input.getNumber(3) + 0.5)
    local send    = input.getBool(1)
    local reset   = input.getBool(2)

    -- Boot: latch config on first valid ID
    if nd.state == S_IDLE and cfg_id > 0 then
        nd.id     = cfg_id
        nd.secret = cfg_key
        nd.target = cfg_tgt
        nd.state  = S_BEACON
    end

    -- Reset (rising edge)
    if reset and not nd.prev_reset then
        nd.state     = S_BEACON
        nd.sess_key  = 0
        nd.seq_out   = 0
        nd.seq_in    = -1
        nd.timeout   = 0
        output.setBool(1, false)
        set_dp("RST", 255, 140, 0)
    end
    nd.prev_reset = reset

    -- ── State machine ─────────────────────────────────────────

    if nd.state == S_IDLE then
        set_dp("OFF", 40, 40, 40)

    elseif nd.state == S_BEACON then
        set_dp("BCN", 220, 180, 0)
        -- Broadcast beacon every 30 ticks (~0.5 s)
        if nd.tick - nd.last_beacon >= 30 then
            nd.last_beacon = nd.tick
            tx(make_packet(PKT_BEACON, nd.id, 0, 0, 0, nil, 0))
        end
        -- Listen for HELLO addressed to us
        local p = rx()
        if valid(p) and p[1] == PKT_HELLO and p[3] == nd.id then
            local peer_token = p[4]
            nd.sess_key = lcg(math.floor(math.abs(nd.secret)) + math.floor(peer_token)) % 65535
            nd.state    = S_HANDSHAKE
            nd.timeout  = 0
            tx(make_packet(PKT_ACK, nd.id, math.floor(p[2]), nd.sess_key, 0, nil, 0))
        end
        -- Also respond to beacons when we are the responder
        if valid(p) and p[1] == PKT_BEACON then
            local peer = math.floor(p[2])
            if peer > 0 and (nd.target == 0 or nd.target == peer) then
                local our_tok = nd.tick % 65535
                nd.sess_key = lcg(math.floor(math.abs(nd.secret)) + our_tok) % 65535
                nd.state    = S_HANDSHAKE
                nd.timeout  = 0
                tx(make_packet(PKT_HELLO, nd.id, peer, our_tok, 0, nil, 0))
                -- Remember who we're handshaking with
                nd.target = peer
            end
        end

    elseif nd.state == S_HANDSHAKE then
        set_dp("HSK", 255, 140, 0)
        nd.timeout = nd.timeout + 1
        if nd.timeout > 180 then          -- 3 s timeout → retry
            nd.timeout = 0
            nd.state   = S_BEACON
        end
        local p = rx()
        -- Initiator waiting for ACK
        if valid(p) and p[1] == PKT_ACK and p[3] == nd.id then
            nd.state = S_CONNECTED
            nd.timeout = 0
            output.setBool(1, true)
            set_dp("CON", 0, 230, 80)
        end
        -- Responder: our HELLO was acked, peer should now send DATA
        -- Fall through to CONNECTED on first valid DATA packet addressed to us
        if valid(p) and p[1] == PKT_DATA and p[3] == nd.id then
            nd.state = S_CONNECTED
            nd.timeout = 0
            output.setBool(1, true)
        end

    elseif nd.state == S_CONNECTED then
        nd.rx_fresh = false
        nd.timeout = nd.timeout + 1

        local p = rx()

        -- Incoming DATA
        if valid(p) and p[1] == PKT_DATA and p[3] == nd.id then
            local seq = math.floor(p[5])
            if seq > nd.seq_in then           -- anti-replay: only accept newer seq
                nd.seq_in   = seq
                nd.timeout  = 0
                nd.rx_fresh = true
                local d = unpack_payload(p, nd.sess_key)
                for i = 1, 9 do output.setNumber(15 + i, d[i]) end
                output.setBool(2, true)
                set_dp("RX!", 0, 180, 255)
            end
        else
            output.setBool(2, false)
            -- Keepalive timeout: 600 ticks (10 s) with no valid packet → reconnect
            if nd.timeout > 600 then
                nd.state = S_BEACON
                nd.timeout = 0
                output.setBool(1, false)
                set_dp("TO!", 255, 60, 60)
            else
                if dp.label ~= "TX!" then set_dp("CON", 0, 230, 80) end
            end
        end

        -- Incoming CLOSE
        if valid(p) and p[1] == PKT_CLOSE and p[3] == nd.id then
            nd.state = S_BEACON
            nd.timeout = 0
            output.setBool(1, false)
            set_dp("DIS", 255, 60, 60)
        end

        -- Send on rising edge of b[1]
        if send and not nd.send_held then
            nd.send_held = true
            nd.seq_out   = nd.seq_out + 1
            local payload = {}
            for i = 1, 9 do payload[i] = input.getNumber(3 + i) end
            tx(make_packet(PKT_DATA, nd.id, nd.target, nd.sess_key, nd.seq_out, payload, nd.sess_key))
            set_dp("TX!", 255, 120, 0)
        elseif not send then
            nd.send_held = false
        end
    end
end

-- ──────────────────────────────────────────────────────────────
-- 1×1 STATUS DISPLAY  (32×32 pixels)
-- Shows a colour-coded status panel with 3-char label
-- ──────────────────────────────────────────────────────────────

function onDraw()
    local W = screen.getWidth()
    local H = screen.getHeight()

    -- Background
    screen.setColor(6, 8, 14)
    screen.drawRectF(0, 0, W, H)

    local r, g, b = dp.r, dp.g, dp.b

    -- Blink the colour block during TX/RX
    local blink_on = (nd.tick % 6) < 3
    if (dp.label == "TX!" or dp.label == "RX!") and not blink_on then
        r, g, b = r // 3, g // 3, b // 3
    end

    -- Colour block (fills most of the screen)
    screen.setColor(r, g, b)
    screen.drawRectF(1, 1, W - 2, H - 10)

    -- Thin separator line
    screen.setColor(20, 20, 30)
    screen.drawLine(0, H - 10, W, H - 10)

    -- Status label (bottom strip)
    screen.setColor(200, 200, 200)
    screen.drawText(2, H - 8, dp.label)

    -- Node ID (top-right, small)
    if nd.id > 0 then
        screen.setColor(30, 30, 50)
        screen.drawRectF(W - 12, 1, 11, 7)
        screen.setColor(160, 160, 180)
        screen.drawText(W - 11, 2, tostring(nd.id))
    end
end
