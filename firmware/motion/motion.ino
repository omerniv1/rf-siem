// SPDX-License-Identifier: GPL-3.0-only
/*
 * motion.ino - ESP32-C3 motion sensing through Wi-Fi (rf-siem, motion mode)
 *
 * The motion detection is ESPectre by Francesco Pace (GPL-3.0-only):
 * https://github.com/francescopace/espectre
 * This sketch starts from its MotionDetection example. It joins the home Wi-Fi, runs the
 * detector and prints one JSON object per line over USB, like the sniffer does.
 *
 * Events:
 *   motion_sample  twice per second: score, threshold, state
 *   motion         only when the state changes
 *   heartbeat      every 60 s
 * state is "motion", "idle" or "unavailable". Not ready is always "unavailable", never "idle".
 *
 * Lines starting with INFO, WARN or FAULT are not JSON on purpose: the bridge logs them.
 * Setup: copy arduino_secrets.example.h to arduino_secrets.h and fill it in.
 */
#include <WiFi.h>
#include <ESPectre.h>
#include <esp_timer.h>

#include "arduino_secrets.h"

static const char*    SENSOR_ID        = "esp32c3-rf";
static const uint32_t SAMPLE_EVERY_MS  = 500;
static const uint32_t HEARTBEAT_MS     = 60000;
static const uint32_t RECONNECT_MS     = 30000;
static const size_t   TX_BUFFER_BYTES  = 4096;

static const uint8_t  AP_BSSID[6] = SECRET_BSSID;

static ESPectre    sensor;
static const char* sentState       = "";   // last state the PC received
static const char* lastPhase       = "";
static uint32_t    lastSampleMs    = 0;
static uint32_t    lastHeartbeatMs = 0;
static uint32_t    offlineSinceMs  = 0;
static uint32_t    droppedLines    = 0;

// Sends a whole line or nothing. False if it was not sent.
static bool sendLine(const char* line) {
  if (!Serial) return false;   // no program is reading
  const int len = strlen(line);
  if (Serial.availableForWrite() < len) {
    droppedLines++;
    return false;
  }
  Serial.write(reinterpret_cast<const uint8_t*>(line), len);
  return true;
}

static bool sendMotionEvent(const char* event, const char* state) {
  char line[192];
  snprintf(line, sizeof(line),
           "{\"sensor\":\"%s\",\"event\":\"%s\",\"score\":%.3f,\"threshold\":%.3f,\"state\":\"%s\"}\n",
           SENSOR_ID, event, sensor.movement(), sensor.threshold(), state);
  return sendLine(line);
}

static void sendHeartbeat() {
  char line[160];
  snprintf(line, sizeof(line),
           "{\"sensor\":\"%s\",\"event\":\"heartbeat\",\"mode\":\"motion\",\"uptime_s\":%lu,\"dropped\":%lu}\n",
           SENSOR_ID, static_cast<unsigned long>(esp_timer_get_time() / 1000000),
           static_cast<unsigned long>(droppedLines));
  sendLine(line);
}

// Staying on one access point matters: on a mesh the board would otherwise roam to a far one.
static void joinWifi() {
  WiFi.begin(SECRET_SSID, SECRET_PASSWORD, SECRET_CHANNEL, AP_BSSID);
  offlineSinceMs = millis();
}

// Says why there is no motion result yet.
static void reportPhase() {
  const char* phase = "INFO: ready\n";
  if (WiFi.status() != WL_CONNECTED) {
    phase = "INFO: waiting for Wi-Fi\n";
  } else if (sensor.runtime().snapshot().calibrating) {
    phase = "INFO: calibrating, keep the room still\n";
  } else if (!sensor.ready()) {
    phase = "INFO: waiting for Wi-Fi signal data\n";
  }
  if (phase != lastPhase && sendLine(phase)) lastPhase = phase;
}

void setup() {
  Serial.setTxBufferSize(TX_BUFFER_BYTES);
  Serial.begin(115200);

  WiFi.persistent(false);   // do not store the password in the board's settings memory
  WiFi.mode(WIFI_STA);
  joinWifi();

  sensor.onFault([](const char* message) { Serial.printf("FAULT: %s\n", message); });
  while (!sensor.begin()) {
    Serial.println("FAULT: motion sensing did not start, trying again");
    delay(5000);
  }
  sendHeartbeat();
}

void loop() {
  sensor.loop();
  const uint32_t now = millis();

  if (WiFi.status() == WL_CONNECTED) {
    offlineSinceMs = now;
  } else if (now - offlineSinceMs >= RECONNECT_MS) {
    Serial.printf("WARN: no Wi-Fi (status %d), joining again\n", static_cast<int>(WiFi.status()));
    WiFi.disconnect();
    joinWifi();
  }
  reportPhase();

  const char* state = !sensor.ready() ? "unavailable" : sensor.motion() ? "motion" : "idle";
  // Kept until it is really sent, so a PC that connects late still learns the current state.
  if (strcmp(state, sentState) != 0 && sendMotionEvent("motion", state)) sentState = state;

  if (now - lastSampleMs >= SAMPLE_EVERY_MS) {
    lastSampleMs = now;
    sendMotionEvent("motion_sample", state);
  }
  if (now - lastHeartbeatMs >= HEARTBEAT_MS) {
    lastHeartbeatMs = now;
    sendHeartbeat();
  }
  delay(10);
}
