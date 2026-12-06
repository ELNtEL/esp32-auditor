#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>

typedef struct{
  uint8_t kind;
  uint8_t sender[6];
  uint8_t rssi;

}FrameInfo;


QueueHandle_t frameQueue;



volatile uint32_t beaconCount = 0;
volatile uint32_t deauthCount = 0;
volatile  int8_t lastBeaconRssi = 0;
volatile uint8_t lastBeaconSender[6];

void snifferCallback(void *buf, wifi_promiscuous_pkt_type_t type) {
  wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;

  
  

  

  if(firstByte == 0x80){

    beaconCount++;
    lastBeaconRssi = pkt->rx_ctrl.rssi;
    memcpy((void *)lastBeaconSender, pkt->payload + 10, 6);
  }
  else if(firstByte == 0xC0){
    deauthCount++;
  }
frameCount++;




 
}

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();

  esp_wifi_set_promiscuous_rx_cb(snifferCallback);   // "call this function for each frame"
  esp_wifi_set_promiscuous(true);                    // turn sniffing on
  esp_wifi_set_channel(11, WIFI_SECOND_CHAN_NONE);   // listen on channel 11
}

void loop() {
  
 Serial.printf("beacons: %u   deauths: %u   last: %02X:%02X:%02X:%02X:%02X:%02X  %d dBm\n",
              beaconCount, deauthCount,
              lastBeaconSender[0], lastBeaconSender[1], lastBeaconSender[2],
              lastBeaconSender[3], lastBeaconSender[4], lastBeaconSender[5],
              lastBeaconRssi);
  beaconCount = 0;
  deauthCount = 0;
  delay(1000);
}