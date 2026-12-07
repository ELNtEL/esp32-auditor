#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <PubSubClient.h>
#include "secrets.h"

#define DEAUTH_THRESHOLD 3
#define LEARNING_MS      60000

// ---------- types ----------

typedef struct {
  char text[100];
} Alert;

typedef struct {
  char    ssid[33];
  uint8_t bssid[6];
  uint8_t channel;
  int8_t  rssi;
  bool    encrypted;
} BeaconInfo;

typedef struct {
  char    ssid[33];
  uint8_t bssid[6];
  uint8_t channel;
  bool    encrypted;
} SeenAP;

// ---------- globals ----------

QueueHandle_t alertQueue;
QueueHandle_t BeaconQueue;

WiFiClient   netClient;
PubSubClient mqtt(netClient);

SeenAP table[30];
int tableCount = 0;

volatile uint32_t beaconCount = 0;
volatile uint32_t deauthCount = 0;
volatile uint8_t  lastDeauthSender[6];
volatile uint8_t  lastDeauthReceiver[6];
volatile uint8_t  lastDeauthChannel = 0;
volatile uint8_t  currentChannel = 1;

// ---------- helpers ----------

void printMac(volatile uint8_t *m) {
  Serial.printf("%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
}

// writes a MAC address as text into out (needs at least 18 bytes)
void formatMac(char *out, volatile uint8_t *m) {
  snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
}

bool publishOnce(const char *topic, const char *message) {
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  unsigned long start = millis();
  while (WiFi.status() != WL_CONNECTED) {
    if (millis() - start > 10000) return false;
    delay(200);
  }

  mqtt.setServer(MQTT_HOST, 1883);
  bool ok = false;
  if (mqtt.connect("esp32-auditor", MQTT_USER, MQTT_PASS)) {
    ok = mqtt.publish(topic, message);
    mqtt.disconnect();
  }

  WiFi.disconnect();
  return ok;
}

// ---------- evil twin table ----------

int findExact(const BeaconInfo *b) {
  for (int i = 0; i < tableCount; i++) {
    if (strcmp(table[i].ssid, b->ssid) == 0 && memcmp(table[i].bssid, b->bssid, 6) == 0) {
      return i;
    }
  }
  return -1;
}

bool ssidKnown(const BeaconInfo *b) {
  for (int i = 0; i < tableCount; i++) {
    if (strcmp(table[i].ssid, b->ssid) == 0) return true;
  }
  return false;
}

bool knownIsEncrypted(const BeaconInfo *b) {
  for (int i = 0; i < tableCount; i++) {
    if (strcmp(table[i].ssid, b->ssid) == 0 && table[i].encrypted) return true;
  }
  return false;
}

void addEntry(const BeaconInfo *b) {
  if (tableCount >= 30) return;
  strcpy(table[tableCount].ssid, b->ssid);
  memcpy(table[tableCount].bssid, b->bssid, 6);
  table[tableCount].channel   = b->channel;
  table[tableCount].encrypted = b->encrypted;
  tableCount++;
}

// ---------- sniffer ----------

void snifferCallback(void *buf, wifi_promiscuous_pkt_type_t type) {
  wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;
  uint8_t firstByte = pkt->payload[0];

  if (firstByte == 0x80) {                         // beacon
    beaconCount++;

    BeaconInfo info;
    memcpy(info.bssid, pkt->payload + 10, 6);
    info.channel   = pkt->rx_ctrl.channel;
    info.rssi      = pkt->rx_ctrl.rssi;
    info.encrypted = pkt->payload[34] & 0x10;
    info.ssid[0]   = 0;

    uint8_t *p = pkt->payload + 36;
    uint8_t tagId  = p[0];
    uint8_t tagLen = p[1];
    if (tagId == 0 && tagLen <= 32 && pkt->rx_ctrl.sig_len > 38 + tagLen) {
      memcpy(info.ssid, p + 2, tagLen);
      info.ssid[tagLen] = 0;
    }

    xQueueSend(BeaconQueue, &info, 0);
  } else if (firstByte == 0xC0) {                  // deauth
    deauthCount++;
    memcpy((void *)lastDeauthSender,   pkt->payload + 10, 6);
    memcpy((void *)lastDeauthReceiver, pkt->payload + 4,  6);
    lastDeauthChannel = pkt->rx_ctrl.channel;
  }
}

// ---------- tasks ----------

void taskChannelHop(void *param) {
  while (1) {
    esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);
    vTaskDelay(pdMS_TO_TICKS(250));
    currentChannel++;
    if (currentChannel > 13) currentChannel = 1;
  }
}

void taskTwinDetector(void *param) {
  BeaconInfo b;
  while (1) {
    xQueueReceive(BeaconQueue, &b, portMAX_DELAY);

    if (b.ssid[0] == 0) continue;
    if (findExact(&b) >= 0) continue;

    bool learning = millis() < LEARNING_MS;

    if (ssidKnown(&b) && !learning) {
      bool high = knownIsEncrypted(&b) && !b.encrypted;

      char mac[18];
      formatMac(mac, b.bssid);

      Alert a;
      snprintf(a.text, sizeof(a.text), "%s \"%s\" %s ch%u %s",
               high ? "HIGH: open copy of protected network" : "notice: extra AP for",
               b.ssid, mac, b.channel, b.encrypted ? "encrypted" : "OPEN");
      xQueueSend(alertQueue, &a, 0);

      Serial.println(a.text);
    } else {
      Serial.printf("new network: %-24s ", b.ssid);
      printMac(b.bssid);
      Serial.printf("  ch%u  %s\n", b.channel, b.encrypted ? "encrypted" : "OPEN");
    }

    addEntry(&b);
  }
}

// ---------- setup / loop ----------

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();

  BeaconQueue = xQueueCreate(50, sizeof(BeaconInfo));
  alertQueue  = xQueueCreate(20, sizeof(Alert));

  bool ok = publishOnce("auditor/status", "online");     // before sniffing: radio still free
  Serial.println(ok ? "MQTT: published 'online'" : "MQTT: failed");

  xTaskCreate(taskTwinDetector, "twin", 4096, NULL, 1, NULL);

  esp_wifi_set_promiscuous_rx_cb(snifferCallback);
  esp_wifi_set_promiscuous(true);
  xTaskCreate(taskChannelHop, "hop", 2048, NULL, 1, NULL);
}

void loop() {
  Serial.printf("beacons: %u   deauths: %u   known APs: %d\n",
                beaconCount, deauthCount, tableCount);

  if (deauthCount > DEAUTH_THRESHOLD) {
    char sender[18], target[18];
    formatMac(sender, lastDeauthSender);
    formatMac(target, lastDeauthReceiver);

    Alert a;
    snprintf(a.text, sizeof(a.text), "deauth flood ch%u from %s to %s",
             lastDeauthChannel, sender, target);
    xQueueSend(alertQueue, &a, 0);

    Serial.println(a.text);
  }

  // for now: empty the alerts queue and show what's waiting (step 4 will publish these)
  Alert a;
  while (xQueueReceive(alertQueue, &a, 0) == pdTRUE) {
    Serial.print("[queued alert] ");
    Serial.println(a.text);
  }

  beaconCount = 0;
  deauthCount = 0;
  delay(1000);
}