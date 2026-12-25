/*
 * sniffer.ino - ESP32-C3 Wi-Fi activity sensor (rf-siem, sniffer mode)
 *
 * Listens on 2.4 GHz channels 1 to 13 in turn and prints one JSON object per line over USB.
 * It never transmits, and it never copies or prints the contents of data frames.
 *
 * Events:
 *   channel    one per channel visit: frames, bytes, strongest signal, deauth + disassoc count
 *   deauth     one per access point per visit, with a count
 *   disassoc   same as deauth
 *   beacon     a nearby network, at most once every 30 s for each one
 *   heartbeat  every 60 s
 *
 * Board: esp32:esp32:esp32c3:CDCOnBoot=cdc (without CDCOnBoot, Serial does not go to USB)
 */
#include <WiFi.h>
#include <esp_timer.h>
#include <esp_wifi.h>

// ------------------------------------------------------------------ config
static const char*    SENSOR_ID       = "esp32c3-rf";
static const uint8_t  MAX_CHANNEL     = 13;
static const uint32_t DWELL_MS        = 200;     // time on each channel
static const uint32_t REPORT_EVERY_MS = 30000;   // report the same beacon at most this often
static const uint32_t HEARTBEAT_MS    = 60000;
static const size_t   TX_BUFFER_BYTES = 8192;
static const size_t   QUEUE_FRAMES    = 128;
static const int8_t   RSSI_NONE       = -127;    // rssi_max of a visit that heard nothing

// ------------------------------------------------------------------ 802.11 constants
static const uint8_t  SUBTYPE_BEACON    = 0x80;
static const uint8_t  SUBTYPE_DISASSOC  = 0xA0;
static const uint8_t  SUBTYPE_DEAUTH    = 0xC0;
static const uint8_t  FLAG_PROTECTED    = 0x40;  // second frame-control byte
static const uint16_t MAC_HEADER_LEN    = 24;
static const uint16_t FCS_LEN           = 4;
static const uint16_t BEACON_FIXED_LEN  = 12;    // timestamp(8) + beacon interval(2) + capability(2)
static const uint16_t CAPABILITY_OFFSET = 10;    // within the beacon fixed fields
static const uint16_t CAP_PRIVACY       = 0x0010;
static const uint8_t  ELEMENT_SSID      = 0;
static const uint8_t  ELEMENT_DS_PARAMS = 3;     // holds the access point's real channel
static const uint8_t  SSID_MAX_BYTES    = 32;

struct MgmtFrame {
  uint8_t  subtype;
  int8_t   rssi;
  uint8_t  channel;    // beacon: channel the access point says it is on; others: channel we heard it on
  uint8_t  addr1[6];   // receiver / destination
  uint8_t  addr2[6];   // transmitter / source
  uint8_t  addr3[6];   // BSSID
  uint16_t reason;     // deauth / disassoc only; 0 if the frame is encrypted
  bool     privacy;    // beacon only
  uint8_t  ssidLen;
  uint8_t  ssid[SSID_MAX_BYTES];
};

struct ChannelCounters {
  uint32_t frames;
  uint32_t bytes;
  uint32_t deauth;     // deauth + disassoc
  int8_t   rssiMax;
};

static QueueHandle_t   frameQueue;
static uint32_t        lastHeartbeatMs = 0;
static uint32_t        sweep           = 0;
static uint32_t        droppedLocal    = 0;   // lost in the main loop: bucket table full, or line not sent

// Shared between the Wi-Fi driver task and the main loop. Only touch inside countersMux.
static portMUX_TYPE    countersMux = portMUX_INITIALIZER_UNLOCKED;
static ChannelCounters counters;
static uint8_t         visitChannel   = 0;
static uint32_t        droppedFrames  = 0;    // queue was full

static void fatal(const char* what) {
  Serial.printf("FATAL: %s\n", what);   // not JSON on purpose: the bridge logs it as a rejected line
  delay(200);
  abort();
}

static inline uint16_t readLe16(const uint8_t* p) {
  return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

// ------------------------------------------------------------------ capture (Wi-Fi driver task)
// Fills in the beacon fields. False if the frame is malformed.
static bool parseBeacon(const uint8_t* p, uint16_t len, MgmtFrame& f) {
  uint16_t pos = MAC_HEADER_LEN + BEACON_FIXED_LEN;
  // The SSID element is always the first element in a beacon.
  if (len < pos + 2 || p[pos] != ELEMENT_SSID) return false;
  const uint8_t ssidLen = p[pos + 1];
  if (ssidLen > SSID_MAX_BYTES || pos + 2 + ssidLen > len) return false;
  f.privacy = (readLe16(p + MAC_HEADER_LEN + CAPABILITY_OFFSET) & CAP_PRIVACY) != 0;
  f.ssidLen = ssidLen;
  memcpy(f.ssid, p + pos + 2, ssidLen);

  // A strong access point is also heard on neighbouring channels, so take its channel from the beacon.
  pos += 2 + ssidLen;
  while (pos + 2 <= len && pos + 2 + p[pos + 1] <= len) {
    if (p[pos] == ELEMENT_DS_PARAMS) {
      if (p[pos + 1] == 1) f.channel = p[pos + 2];
      break;
    }
    pos += 2 + p[pos + 1];
  }
  return true;
}

// Count, copy the few header fields we need, enqueue. No Serial and no blocking here.
static void onFrame(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT && type != WIFI_PKT_DATA) return;
  const wifi_promiscuous_pkt_t* pkt = static_cast<const wifi_promiscuous_pkt_t*>(buf);
  const uint16_t sigLen  = pkt->rx_ctrl.sig_len;
  const int8_t   rssi    = pkt->rx_ctrl.rssi;
  const uint8_t  channel = pkt->rx_ctrl.channel;

  const uint8_t* p = pkt->payload;
  const uint8_t subtype = (type == WIFI_PKT_MGMT && sigLen >= MAC_HEADER_LEN + FCS_LEN) ? (p[0] & 0xF0) : 0;
  const bool isDeauth = subtype == SUBTYPE_DEAUTH || subtype == SUBTYPE_DISASSOC;

  portENTER_CRITICAL(&countersMux);
  if (channel == visitChannel) {
    counters.frames++;
    counters.bytes += sigLen;
    if (isDeauth) counters.deauth++;
    if (rssi > counters.rssiMax) counters.rssiMax = rssi;
  }
  portEXIT_CRITICAL(&countersMux);

  if (!isDeauth && subtype != SUBTYPE_BEACON) return;   // data frames always end here

  const uint16_t len = sigLen - FCS_LEN;
  MgmtFrame f = {};
  f.subtype = subtype;
  f.rssi    = rssi;
  f.channel = channel;
  memcpy(f.addr1, p + 4, 6);
  memcpy(f.addr2, p + 10, 6);
  memcpy(f.addr3, p + 16, 6);
  if (isDeauth) {
    const bool isProtected = (p[1] & FLAG_PROTECTED) != 0;
    if (!isProtected && len >= MAC_HEADER_LEN + 2) f.reason = readLe16(p + MAC_HEADER_LEN);
  } else if (!parseBeacon(p, len, f)) {
    return;
  }

  if (xQueueSend(frameQueue, &f, 0) != pdTRUE) {
    portENTER_CRITICAL(&countersMux);
    droppedFrames++;
    portEXIT_CRITICAL(&countersMux);
  }
}

// ------------------------------------------------------------------ JSON output
// Builds one flat JSON object. Bytes >= 0x80 pass through raw: the bridge decodes them as
// UTF-8 and replaces invalid sequences. A line is sent whole or not at all.
class JsonLine {
 public:
  explicit JsonLine(const char* event) {
    put('{');
    text("sensor", SENSOR_ID);
    text("event", event);
  }

  void text(const char* key, const char* value) {
    bytes(key, reinterpret_cast<const uint8_t*>(value), strlen(value));
  }

  void bytes(const char* key, const uint8_t* data, size_t len) {
    beginKey(key);
    put('"');
    for (size_t i = 0; i < len; i++) escaped(data[i]);
    put('"');
  }

  void mac(const char* key, const uint8_t* m) {
    char s[18];
    snprintf(s, sizeof(s), "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    text(key, s);
  }

  void number(const char* key, long value) {
    beginKey(key);
    char n[12];
    snprintf(n, sizeof(n), "%ld", value);
    putStr(n);
  }

  void boolean(const char* key, bool value) {
    beginKey(key);
    putStr(value ? "true" : "false");
  }

  void emit() {
    put('}');
    put('\n');
    if (!Serial) return;   // no program is reading: nothing is lost that anyone wanted
    if (overflow_ || Serial.availableForWrite() < static_cast<int>(len_)) {
      droppedLocal++;
      return;
    }
    Serial.write(reinterpret_cast<const uint8_t*>(buf_), len_);
  }

 private:
  void beginKey(const char* key) {
    if (!first_) put(',');
    first_ = false;
    put('"');
    putStr(key);
    putStr("\":");
  }

  void escaped(uint8_t b) {
    if (b == '"' || b == '\\') {
      put('\\');
      put(static_cast<char>(b));
    } else if (b < 0x20 || b == 0x7F) {
      char u[7];
      snprintf(u, sizeof(u), "\\u%04x", b);
      putStr(u);
    } else {
      put(static_cast<char>(b));
    }
  }

  void putStr(const char* s) {
    while (*s) put(*s++);
  }

  void put(char c) {
    if (len_ >= sizeof(buf_)) {
      overflow_ = true;
      return;
    }
    buf_[len_++] = c;
  }

  char   buf_[512];
  size_t len_      = 0;
  bool   first_    = true;
  bool   overflow_ = false;
};

// ------------------------------------------------------------------ beacon dedupe
struct SeenEntry {
  uint32_t key;      // 0 = empty slot (beaconKey never returns 0)
  uint32_t lastMs;
};
static SeenEntry seen[256];

static const uint32_t FNV_OFFSET = 2166136261u;
static const uint32_t FNV_PRIME  = 16777619u;

static uint32_t fnv1a(uint32_t h, const uint8_t* data, size_t len) {
  for (size_t i = 0; i < len; i++) {
    h ^= data[i];
    h *= FNV_PRIME;
  }
  return h;
}

// Encryption and channel are part of the key, so a clone that differs in either is reported at once.
static uint32_t beaconKey(const MgmtFrame& f) {
  const uint8_t traits[2] = {static_cast<uint8_t>(f.privacy), f.channel};
  uint32_t h = fnv1a(FNV_OFFSET, traits, sizeof(traits));
  h = fnv1a(h, f.addr3, 6);
  h = fnv1a(h, f.ssid, f.ssidLen);
  return h == 0 ? 1 : h;
}

// True if `key` was not reported within REPORT_EVERY_MS. Reuses the oldest slot when full.
static bool shouldReport(uint32_t key, uint32_t now) {
  size_t stalest = 0;
  for (size_t i = 0; i < sizeof(seen) / sizeof(seen[0]); i++) {
    if (seen[i].key == key) {
      if (now - seen[i].lastMs < REPORT_EVERY_MS) return false;
      seen[i].lastMs = now;
      return true;
    }
    if (now - seen[i].lastMs > now - seen[stalest].lastMs) stalest = i;
  }
  seen[stalest] = {key, now};
  return true;
}

// ------------------------------------------------------------------ deauth / disassoc grouping
// One bucket per (BSSID, subtype) per visit, so a flood becomes one event with a count.
struct DeauthBucket {
  bool     used;
  uint8_t  subtype;
  uint8_t  bssid[6];
  uint8_t  lastSrc[6];
  uint8_t  lastDst[6];
  uint16_t lastReason;
  int8_t   maxRssi;
  uint8_t  channel;
  uint32_t count;
};
static DeauthBucket deauthBuckets[16];

static void countDeauth(const MgmtFrame& f) {
  DeauthBucket* slot = nullptr;
  for (DeauthBucket& b : deauthBuckets) {
    if (b.used && b.subtype == f.subtype && memcmp(b.bssid, f.addr3, 6) == 0) {
      slot = &b;
      break;
    }
    if (!b.used && slot == nullptr) slot = &b;   // first free slot, unless a match follows
  }
  if (slot == nullptr) {
    droppedLocal++;
    return;
  }
  if (!slot->used) {
    *slot = {};
    slot->used    = true;
    slot->subtype = f.subtype;
    slot->maxRssi = f.rssi;
    memcpy(slot->bssid, f.addr3, 6);
  }
  slot->count++;
  memcpy(slot->lastSrc, f.addr2, 6);
  memcpy(slot->lastDst, f.addr1, 6);
  slot->lastReason = f.reason;
  slot->channel    = f.channel;
  if (f.rssi > slot->maxRssi) slot->maxRssi = f.rssi;
}

static void flushDeauth(uint32_t windowMs) {
  for (DeauthBucket& b : deauthBuckets) {
    if (!b.used) continue;
    JsonLine j(b.subtype == SUBTYPE_DEAUTH ? "deauth" : "disassoc");
    j.mac("bssid", b.bssid);
    j.mac("src", b.lastSrc);
    j.mac("dst", b.lastDst);
    j.number("reason", b.lastReason);
    j.number("count", static_cast<long>(b.count));
    j.number("window_ms", static_cast<long>(windowMs));
    j.number("rssi", b.maxRssi);
    j.number("ch", b.channel);
    j.emit();
    b.used = false;
  }
}

// ------------------------------------------------------------------ events
static bool isHiddenSsid(const uint8_t* ssid, uint8_t len) {
  for (uint8_t i = 0; i < len; i++) {
    if (ssid[i] != 0) return false;
  }
  return true;   // zero-length or all-NUL SSID
}

static void handleFrame(const MgmtFrame& f) {
  if (f.subtype != SUBTYPE_BEACON) {
    countDeauth(f);
    return;
  }
  if (!Serial) return;   // do not mark a network as reported while no program is reading
  if (!shouldReport(beaconKey(f), millis())) return;
  const bool hidden = isHiddenSsid(f.ssid, f.ssidLen);
  JsonLine j("beacon");
  j.mac("bssid", f.addr3);
  j.bytes("ssid", f.ssid, hidden ? 0 : f.ssidLen);
  j.boolean("hidden", hidden);
  j.boolean("enc", f.privacy);
  j.number("rssi", f.rssi);
  j.number("ch", f.channel);
  j.emit();
}

static void emitHeartbeat() {
  lastHeartbeatMs = millis();
  portENTER_CRITICAL(&countersMux);
  const uint32_t dropped = droppedFrames;
  portEXIT_CRITICAL(&countersMux);
  JsonLine j("heartbeat");
  j.text("mode", "sniffer");
  j.number("uptime_s", static_cast<long>(esp_timer_get_time() / 1000000));   // 64-bit, does not wrap like millis()
  j.number("dropped", static_cast<long>(dropped + droppedLocal));
  j.emit();
}

// ------------------------------------------------------------------ one channel visit
static void visit(uint8_t channel) {
  const esp_err_t err = esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
  if (err != ESP_OK) {
    // Skip this channel instead of aborting, which would reboot forever.
    Serial.printf("WARN: channel %u refused: %s\n", channel, esp_err_to_name(err));
    delay(DWELL_MS);
    return;
  }

  portENTER_CRITICAL(&countersMux);
  counters = {0, 0, 0, RSSI_NONE};
  visitChannel = channel;
  portEXIT_CRITICAL(&countersMux);

  MgmtFrame f;
  const uint32_t start = millis();
  while (millis() - start < DWELL_MS) {
    if (xQueueReceive(frameQueue, &f, pdMS_TO_TICKS(10)) == pdTRUE) handleFrame(f);
  }

  portENTER_CRITICAL(&countersMux);
  const ChannelCounters c = counters;
  visitChannel = 0;   // stop counting while this visit is reported
  portEXIT_CRITICAL(&countersMux);
  const uint32_t windowMs = millis() - start;

  // Only what is waiting now, so a flood cannot hold us on this channel.
  for (UBaseType_t left = uxQueueMessagesWaiting(frameQueue); left > 0; left--) {
    if (xQueueReceive(frameQueue, &f, 0) == pdTRUE) handleFrame(f);
  }
  flushDeauth(windowMs);

  JsonLine j("channel");
  j.number("sweep", static_cast<long>(sweep));
  j.number("ch", channel);
  j.number("frames", static_cast<long>(c.frames));
  j.number("bytes", static_cast<long>(c.bytes));
  j.number("rssi_max", c.rssiMax);
  j.number("deauth", static_cast<long>(c.deauth));
  j.emit();
}

// ------------------------------------------------------------------ main
void setup() {
  Serial.setTxBufferSize(TX_BUFFER_BYTES);
  Serial.begin(115200);

  frameQueue = xQueueCreate(QUEUE_FRAMES, sizeof(MgmtFrame));
  if (frameQueue == nullptr) fatal("frame queue allocation failed");

  WiFi.persistent(false);   // leave Wi-Fi settings stored in flash alone
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));

  // Channels 1-13. The default world-safe range stops at 11.
  wifi_country_t country = {};
  memcpy(country.cc, "IL", 2);
  country.schan        = 1;
  country.nchan        = MAX_CHANNEL;
  country.max_tx_power = 20;
  country.policy       = WIFI_COUNTRY_POLICY_MANUAL;
  ESP_ERROR_CHECK(esp_wifi_set_country(&country));

  wifi_promiscuous_filter_t filter = {};
  filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA;
  ESP_ERROR_CHECK(esp_wifi_set_promiscuous_filter(&filter));
  ESP_ERROR_CHECK(esp_wifi_set_promiscuous_rx_cb(&onFrame));
  ESP_ERROR_CHECK(esp_wifi_set_promiscuous(true));

  emitHeartbeat();
}

void loop() {
  sweep++;
  for (uint8_t ch = 1; ch <= MAX_CHANNEL; ch++) {
    visit(ch);
    if (millis() - lastHeartbeatMs >= HEARTBEAT_MS) emitHeartbeat();
  }
}
