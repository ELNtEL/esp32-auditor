#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>


#define DEAUTH_THRESHOLD 3
#define LEARNING_MS 60000
typedef struct{
  char ssid[33];
  uint8_t bssid[6];
  uint8_t channel;
  int8_t rssi;

}BeaconInfo;


QueueHandle_t BeaconQueue;




typedef struct{
  char ssid[33];
  uint8_t bssid[6];
  uint8_t channel;

}SeenAP;

SeenAP table[30];

int tableCount = 0;





volatile uint32_t beaconCount = 0;
volatile uint32_t deauthCount = 0;
volatile  int8_t lastBeaconRssi = 0;
volatile uint8_t lastBeaconSender[6];
volatile uint8_t lastDeauthSender[6];
volatile uint8_t lastDeauthReceiver[6];
volatile uint8_t lastDeauthChannel = 0;
volatile uint8_t currentChannel = 1;

volatile char LastBeaconSsid[33];



void tasKChannelHop(void *param){
  while(1){
    esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);
    vTaskDelay(pdMS_TO_TICKS(250));
    currentChannel++;
    if(currentChannel>13) currentChannel = 1;
  }
}
int findExact(BeaconInfo *b) {
  for (int i = 0; i < tableCount; i++) {
    if (strcmp(table[i].ssid, b->ssid) == 0 && memcmp(table[i].bssid, b->bssid, 6) == 0) {
      return i;
    }
  }
  return -1;
}

void snifferCallback(void *buf, wifi_promiscuous_pkt_type_t type) {
  wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;
  uint8_t firstByte = pkt->payload[0];

  if (firstByte == 0x80) {                       // beacon
    beaconCount++;

    BeaconInfo info;
    memcpy(info.bssid, pkt->payload + 10, 6);
    info.channel = pkt->rx_ctrl.channel;
    info.rssi    = pkt->rx_ctrl.rssi;
    info.ssid[0] = 0;                            // empty unless we find a valid name

    uint8_t *p = pkt->payload + 36;
    uint8_t tagId  = p[0];
    uint8_t tagLen = p[1];
    if (tagId == 0 && tagLen <= 32 && pkt->rx_ctrl.sig_len > 38 + tagLen) {
      memcpy(info.ssid, p + 2, tagLen);
      info.ssid[tagLen] = 0;
    }

    xQueueSend(BeaconQueue, &info, 0);
  } else if (firstByte == 0xC0) {                // deauth
    deauthCount++;
    memcpy((void *)lastDeauthSender,   pkt->payload + 10, 6);
    memcpy((void *)lastDeauthReceiver, pkt->payload + 4,  6);
    lastDeauthChannel = pkt->rx_ctrl.channel;
  }
}

void printMac(volatile uint8_t *m) {
  Serial.printf("%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
}
void taskTwinDetector(void *param){
  BeaconInfo b;

  while(1){
    xQueueReceive(BeaconQueue, &b, portMAX_DELAY);

    Serial.printf("%-24s ", b.ssid[0] ? b.ssid : "<hidden>");
    printMac(b.bssid);
    Serial.printf("  ch%2u  %d dBm\n", b.channel, b.rssi);
  }
  
}



void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  BeaconQueue = xQueueCreate(50, sizeof(BeaconInfo));
  xTaskCreate(taskTwinDetector, "twin", 4069, NULL, 1, NULL);




  esp_wifi_set_promiscuous_rx_cb(snifferCallback);   // "call this function for each frame"
  esp_wifi_set_promiscuous(true);
  xTaskCreate(tasKChannelHop, "hop", 2048, NULL, 1, NULL);
                    

}

void loop() {
  Serial.printf("beacons: %u   deauths: %u\n", beaconCount, deauthCount);

  Serial.printf("  last beacon: %-24s ",
                LastBeaconSsid[0] ? (const char *)LastBeaconSsid : "<hidden>");
  printMac(lastBeaconSender);
  Serial.printf("  %d dBm\n", lastBeaconRssi);

  if (deauthCount > DEAUTH_THRESHOLD) {
    Serial.printf("!!! ALERT: possible deauth flood on channel %u !!!\n", lastDeauthChannel);
    Serial.print("  claimed sender (router): ");
    printMac(lastDeauthSender);
    Serial.print("\n  target: ");
    printMac(lastDeauthReceiver);
    Serial.println();
  }

  beaconCount = 0;
  deauthCount = 0;
  delay(1000);
}