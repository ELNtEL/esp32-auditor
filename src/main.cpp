#include <Arduino.h>
#include <WiFi.h>
#include <BLE.h>

// ---------- data ----------
enum ReportType { REPORT_WIFI, REPORT_BLE };   // REPORT_WIFI = 0, REPORT_BLE = 1

typedef struct {
  uint8_t  type;        // REPORT_WIFI or REPORT_BLE
  char     name[33];    // SSID, or BLE device name ("" if none)
  char     addr[18];    // address as text: "AA:BB:CC:11:22:33" + ending 0
  int8_t   rssi;
  uint8_t  channel;     
  uint8_t  auth;        
} Report;


QueueHandle_t reportQueue;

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
  Report r;
  r.type = REPORT_WIFI;
  while (1) {
    int n = WiFi.scanNetworks();
    for (int i = 0; i < n; i++) {
      strncpy(r.name, WiFi.SSID(i).c_str(), 32); r.name[32] = 0;
      strncpy(r.addr, WiFi.BSSIDstr(i).c_str(), 17); r.addr[17] = 0;
     
      r.rssi    = WiFi.RSSI(i);
      r.channel = WiFi.channel(i);
      r.auth    = WiFi.encryptionType(i);
      xQueueSend(reportQueue, &r, 0);
    }
    WiFi.scanDelete();
    vTaskDelay(pdMS_TO_TICKS(5000));
  }
}

void taskReporter(void *param) {
  Report r;
  while (1) {
    xQueueReceive(reportQueue, &r, portMAX_DELAY);

    if (r.type == REPORT_WIFI) {
      Serial.printf("WIFI  %-24s %s  ch%2d  %4d dBm  %s",
                    r.name[0] ? r.name : "<hidden>",
                    r.addr, r.channel, r.rssi, authName(r.auth));
      if (r.auth <= 2) {
        Serial.print("  <-- WEAK");
      }
      Serial.println();
    } else {
      Serial.printf("BLE   %-24s %s        %4d dBm\n",
                    r.name[0] ? r.name : "",
                    r.addr, r.rssi);
    }
  }
}

void taskBleScan(void *param) {
  BLE.begin("auditor");
  BLEScan scan = BLE.getScan();
  scan.setActiveScan(true);

  while (1) {
    BLEScan::Results results = scan.startBlocking(5000);   // listen for 5 s
    
    Report r;
    


    for (const BLEAdvertisedDevice &dev : results) {
      r.type = REPORT_BLE;
      strncpy(r.addr, dev.getAddress().toString().c_str(), 17); r.addr[17] = 0;
      r.rssi= dev.getRSSI();
      r.channel = 0;
      r.auth = 0;


      if(dev.haveName()){
        strncpy(r.name, dev.getName().c_str(), 32); r.name[32] = 0;

      }else{
        r.name[0] =0;
      }
      xQueueSend(reportQueue, &r, 0);

    }

    vTaskDelay(pdMS_TO_TICKS(5000));
  }
}

// ---------- setup ----------

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();

  reportQueue = xQueueCreate(30, sizeof(Report));

  xTaskCreate(taskWifiScan, "wifiScan", 4096, NULL, 1, NULL);
  xTaskCreate(taskReporter, "reporter", 4096, NULL, 1, NULL);
  xTaskCreate(taskBleScan,  "bleScan",  8192, NULL, 1, NULL);
}

void loop() {
  vTaskDelay(pdMS_TO_TICKS(1000));
}