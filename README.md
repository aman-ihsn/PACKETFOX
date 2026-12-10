```
####    ###    ####  #   #  #####  #####  #####   ###   #   #
#   #  #   #  #      #  #   #        #    #      #   #   # #
####   #####  #      ###    ####     #    ####   #   #    #
#      #   #  #      #  #   #        #    #      #   #   # #
#      #   #   ####  #   #  #####    #    #       ###   #   #
```

A passive Wi-Fi/BLE packet sniffer and wardriving dashboard for the ESP32.
Listen-only: no deauth, no packet injection, no credential capture.

## Features
- Wi-Fi and BLE scanning with device-type guessing
- Web dashboard hosted on the ESP32
- Saved Wi-Fi networks and connect log
- GPS tagging from your phone, with manual entry as a fallback
- Wardrive Stats activity heatmap that survives reboots

## Hardware
- Classic ESP32 board (tested on ESP32-D0WD-V3)
- USB data cable

### Optional aesthetic addition: 1.3" SH1106 OLED
| OLED | ESP32 |
|------|-------|
| VCC  | 3V3   |
| GND  | GND   |
| SDA  | GPIO 32 |
| SCL  | GPIO 33 |

## Setup
1. Install the Arduino IDE and the ESP32 board package.
2. Install the **U8g2** library from the Library Manager.
3. Open `PACKETFOX/PACKETFOX.ino`.
4. Set `AP_SSID` and `AP_PASS` (at least 8 characters).
5. Select your ESP32 board and port, then upload.

If the sketch is too big, choose **Tools → Partition Scheme → Huge APP**.

## Usage
1. Connect to the PACKETFOX hotspot.
2. Open `http://192.168.4.1` in a browser.
3. Add your Wi-Fi on the Networks page if you want it to connect.

## Disclaimer
Device labels are guesses and can be wrong. Follow your local laws.
