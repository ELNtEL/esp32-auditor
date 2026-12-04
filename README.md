# esp32-auditor

A passive Wi-Fi / BLE security auditor for the ESP32-S3, built on FreeRTOS.
It only listens: it scans networks, flags weak ones, and detects deauth floods
and evil-twin access points. It never transmits attacks.

## Milestones

- [x] 1. FreeRTOS tasks basics
- [x] 2. Wi-Fi scan task (SSID, BSSID, channel, RSSI, encryption; flag open/WEP)
- [x] 3. Reporter task + queue
- [~] 4. BLE scan task (scanning works; next: route through the queue)
- [ ] 5. Promiscuous mode: deauth flood detection
- [ ] 6. Evil twin detection
- [ ] 7. MQTT reporting
