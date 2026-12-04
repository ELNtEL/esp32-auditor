#include <Arduino.h>
#include <WiFi.h>
#include <BLE.h>

// ---------- data ----------

typedef struct {
  char     ssid[33];
  uint8_t  bssid[6];
  int8_t   rssi;
  uint8_t  channel;
  uint8_t  auth;
} Netinfo;

QueueHandle_t netQueue;

// ---------- helpers ----------

const char *authName(int type) {
  switch (type) {
    case 0: return "OPEN";
    case 1: return "WEP";
    case 2: return "WPA";
    case 3: return "WPA2";
    case 4: return "WPA/WPA2";
    case 5: return "WPA2-ENT";
    case 6: return "WPA3";
    case 7: return "WPA2/WPA3";
    default: return "OTHER";
  }
}

// ---------- tasks ----------

void taskWifiScan(void *param) {
  Netinfo net;
  while (1) {
    int n = WiFi.scanNetworks();
    for (int i = 0; i < n; i++) {
      strncpy(net.ssid, WiFi.SSID(i).c_str(), 32);
      net.ssid[32] = 0;
      memcpy(net.bssid, WiFi.BSSID(i), 6);
      net.rssi    = WiFi.RSSI(i);
      net.channel = WiFi.channel(i);
      net.auth    = WiFi.encryptionType(i);
      xQueueSend(netQueue, &net, 0);
    }
    WiFi.scanDelete();
    vTaskDelay(pdMS_TO_TICKS(5000));
  }
}

void taskReporter(void *param) {
  Netinfo net;
  while (1) {
    xQueueReceive(netQueue, &net, portMAX_DELAY);
    Serial.printf("WIFI  %-24s %02X:%02X:%02X:%02X:%02X:%02X  ch%2d  %4d dBm  %s",
                  net.ssid[0] ? net.ssid : "<hidden>",
                  net.bssid[0], net.bssid[1], net.bssid[2],
                  net.bssid[3], net.bssid[4], net.bssid[5],
                  net.channel, net.rssi, authName(net.auth));
    if (net.auth <= 2) {
      Serial.print("  <-- WEAK");
    }
    Serial.println();
  }
}

void taskBleScan(void *param) {
  BLE.begin("auditor");
  BLEScan scan = BLE.getScan();
  scan.setActiveScan(true);

  while (1) {
    BLEScan::Results results = scan.startBlocking(5000);   // listen for 5 s
    Serial.printf("\n--- %d BLE devices ---\n", results.size());

    for (const BLEAdvertisedDevice &dev : results) {
      Serial.printf("BLE   %s  %4d dBm  ",
                    dev.getAddress().toString().c_str(),
                    dev.getRSSI());
      if (dev.haveName()) {
        Serial.print(dev.getName().c_str());
      }
      Serial.println();
    }

    vTaskDelay(pdMS_TO_TICKS(5000));
  }
}

// ---------- setup ----------

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();

  netQueue = xQueueCreate(20, sizeof(Netinfo));

  xTaskCreate(taskWifiScan, "wifiScan", 4096, NULL, 1, NULL);
  xTaskCreate(taskReporter, "reporter", 4096, NULL, 1, NULL);
  xTaskCreate(taskBleScan,  "bleScan",  8192, NULL, 1, NULL);
}

void loop() {
  vTaskDelay(pdMS_TO_TICKS(1000));
}