/*
 * PACKETFOX
 * A passive Wi-Fi/BLE sniffer and wardriving dashboard for the ESP32.
 * Scans nearby networks and devices, logs activity, and shows it all
 * on a web dashboard.
 *
 * Optional aesthetic addition: 1.3" SH1106 OLED.
 *
 * Listen-only: no deauth, no packet injection, no credential capture.
 * Open-source firmware. Follow your local laws.
 */

#include <WiFi.h>
#include <WebServer.h>
#include <LittleFS.h>
#include "esp_wifi.h"
#include "esp_wifi_ap_get_sta_list.h"
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEAdvertisedDevice.h>
#include <time.h>
#include <sys/time.h>
#include <string>
#include <math.h>
#include <Wire.h>
#include <U8g2lib.h>


#define OLED_WIDTH   64
#define OLED_HEIGHT  128
#define OLED_SDA_PIN 32
#define OLED_SCL_PIN 33
#define BOOT_BUTTON_PIN 0 

U8G2_SH1106_128X64_NONAME_F_HW_I2C u8g2(U8G2_R1, /* reset=*/ U8X8_PIN_NONE);

const char* HOME_SSID = ""; // 2.4 GHz network you own
const char* HOME_PASS = ""; // password for the same
const char* AP_SSID = "PACKETFOX";
const char* AP_PASS = "changeme123"; // CHANGE THIS before flashing (min 8 characters)

WebServer server(80);
const char* LOG_FILE = "/connect_log.csv";
const char* SCAN_LOG_FILE = "/scan_log.csv";

const char* WIFI_LIST_FILE = "/wifi_list.csv";
String lastLat = "", lastLon = "";   
bool timeSynced = false;
unsigned long lastActivity = 0, lastOledRefresh = 0;
const unsigned long IDLE_DELAY_MS = 15000;  
void touchActivity() { lastActivity = millis(); }


bool manualShowStatus = false;
unsigned long statusFlashUntil = 0;           
const unsigned long CONNECT_FLASH_MS = 5000;  
bool bootButtonLastState = HIGH;
unsigned long bootButtonLastChange = 0;


float idleLoopHz = 1;
unsigned long cpuLoopCounter = 0;
unsigned long lastCpuSample = 0;
float cpuLoadPct = 0;
void calibrateIdleLoopRate() {
  unsigned long count = 0;
  unsigned long start = millis();
  while (millis() - start < 300) {  
    server.handleClient();
    checkBootButton();
    count++;
  }
  idleLoopHz = count / 0.3f;
  if (idleLoopHz < 1) idleLoopHz = 1;
}
float ramUsedPct() {
  uint32_t total = ESP.getHeapSize();
  if (total == 0) return 0;
  return 100.0f * (total - ESP.getFreeHeap()) / total;
}
void checkBootButton() {
  bool state = digitalRead(BOOT_BUTTON_PIN);
  if (state != bootButtonLastState && millis() - bootButtonLastChange > 50) { 
    bootButtonLastChange = millis();
    bootButtonLastState = state;
    if (state == LOW) manualShowStatus = !manualShowStatus;  
  }
}

struct Oui { const char* prefix; const char* vendor; };
Oui OUI_TABLE[] = {
  {"3C:5A:B4", "Google"}, {"DC:A6:32", "Raspberry Pi"}, {"B8:27:EB", "Raspberry Pi"},
  {"A4:C1:38", "Espressif"}, {"24:6F:28", "Espressif"}, {"3C:71:BF", "Espressif"},
  {"F0:18:98", "Apple"}, {"AC:DE:48", "Apple"}, {"00:1A:11", "Google"},
  {"BC:92:6B", "Dell"}, {"E4:5F:01", "Samsung"}, {"00:0C:29", "VMware"},
};
String vendorFor(const String& mac) {
  String prefix = mac.substring(0, 8);
  for (auto& e : OUI_TABLE) if (prefix.equalsIgnoreCase(e.prefix)) return e.vendor;
  return "Unknown";
}
String vendorCell(const String& mac) {
  String v = vendorFor(mac);
  return v == "Unknown" ? "<span class='dim'>Unknown</span>" : v;
}

String bleGuess(BLEAdvertisedDevice& d) {
  if (d.haveName()) {
    String nm = String(d.getName().c_str());
    nm.toLowerCase();
    if (nm.indexOf("flipper") >= 0) return "Flipper Zero";
    if (nm.indexOf("hc-05") >= 0 || nm.indexOf("hc-06") >= 0)
      return "<span class='err'>Possible card skimmer (HC-05/06 module)</span>";
    if (nm.indexOf("nyanbox") >= 0 || nm.indexOf("biscuit") >= 0) return "nyanBOX / Biscuit";
    if (nm.indexOf("meta") >= 0 || nm.indexOf("ray-ban") >= 0 || nm.indexOf("rayban") >= 0)
      return "Meta — smart glasses";
  }
  if (d.haveServiceUUID()) {
    String u = String(d.getServiceUUID().toString().c_str());
    u.toLowerCase();
    if (u.indexOf("fcb2") >= 0) return "Unwanted-tracker alert (DULT)";
    if (u.indexOf("fd5a") >= 0) return "Samsung SmartTag";
    if (u.indexOf("fd5f") >= 0) return "Meta device";
    if (u.indexOf("3081") >= 0 || u.indexOf("3082") >= 0 || u.indexOf("3083") >= 0) return "Flipper Zero";
    if (u.indexOf("6ba1b218") >= 0) return "Meshtastic node";
    if (u.indexOf("180d") >= 0) return "Heart rate / fitness";
    if (u.indexOf("1812") >= 0) return "Keyboard / mouse (HID)";
    if (u.indexOf("1816") >= 0) return "Cycling sensor";
    if (u.indexOf("1826") >= 0) return "Fitness machine";
    if (u.indexOf("110a") >= 0 || u.indexOf("110b") >= 0) return "Audio (A2DP)";
  }
  if (d.haveManufacturerData()) {
    String md = d.getManufacturerData();
    if (md.length() >= 2) {
      uint16_t company = (uint8_t)md[0] | ((uint8_t)md[1] << 8);
      if (company == 0x004C) {  // Apple
        if (md.length() >= 3) {
          uint8_t type = (uint8_t)md[2];
          if (type == 0x07) return "Apple — AirPods";
          if (type == 0x02) return "Apple — iBeacon";
          if (type == 0x10) return "Apple — Nearby (iPhone/iPad)";
          if (type == 0x12) return "Apple — Find My item";
        }
        return "Apple device";
      }
      if (company == 0x0075) return "Samsung device";
      if (company == 0x0006) return "Microsoft device";
      if (company == 0x00E0) return "Google device";
      if (company == 0x0D53) return "Meta device";
      if (company == 0x034D) return "<span class='err'>Axon — camera/Taser</span>";
    }
  }
  if (d.haveAppearance()) {
    uint16_t a = d.getAppearance();
    uint16_t category = a >> 6;
    switch (category) {
      case 1: return "Phone";
      case 2: return "Computer";
      case 3: return "Watch";
      case 8: return "Tag / tracker";
      case 10: return "Media player";
      case 13: return "Heart rate sensor";
      case 15: return "HID (keyboard/mouse)";
      case 18: return "Cycling";
    }
  }
  return "<span class='dim'>Unknown</span>";
}

String esc(String s) {
  s.replace("&", "&amp;"); s.replace("<", "&lt;"); s.replace(">", "&gt;"); s.replace("\"", "&quot;");
  return s;
}

String navLink(const String& href, const String& label, const String& active, const String& page) {
  return "<a href='" + href + "'" + (active == page ? " class='active'" : "") +
         " onclick='showLoader()'>" + label + "</a>";
}
String shell(const String& title, const String& body, const String& active = "home") {
  String h = "<!doctype html><html><head><meta charset='utf-8'>"
    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
    "<title>" + title + "</title><style>"
    ":root{--bg:#05070d;--fg:#c7d0e0;--accent:#4d7cff;--card:#101c35;--card2:#16233f;--border:#263355;--dim2:#6c7892;}"
    "*{box-sizing:border-box;} body{margin:0;"
    "background:linear-gradient(var(--bg),var(--bg)),"
    "repeating-linear-gradient(0deg,rgba(77,124,255,.05) 0 1px,transparent 1px 28px),"
    "repeating-linear-gradient(90deg,rgba(77,124,255,.05) 0 1px,transparent 1px 28px);"
    "color:var(--fg);"
    "font-family:'SF Mono','Menlo','Courier New',monospace;min-height:100vh;font-size:18px;}"
    "header{padding:20px 20px 14px;border-bottom:1px solid var(--border);"
    "display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;}"
    "nav{display:flex;gap:0;margin:0;border-bottom:1px solid var(--border);overflow-x:auto;"
    "-webkit-overflow-scrolling:touch;}"
    "nav a{color:var(--dim2);text-decoration:none;"
    "padding:12px 14px;font-size:11px;font-weight:600;letter-spacing:1px;text-transform:uppercase;"
    "white-space:nowrap;flex:0 0 auto;border-right:1px solid var(--border);transition:.15s;}"
    "nav a.active{color:var(--accent);background:var(--card);border-bottom:2px solid var(--accent);}"
    "main{padding:16px 20px 48px;}"
    ".card{background:var(--card);border:1px solid var(--border);border-radius:2px;"
    "padding:16px;margin-bottom:14px;}"
    ".cardhead{display:flex;align-items:center;gap:10px;margin-bottom:4px;}"
    ".cardhead b{font-size:12px;font-weight:600;letter-spacing:1.5px;text-transform:uppercase;color:var(--dim2);}"
    ".cardhead .chev{margin-left:auto;opacity:.5;font-size:16px;color:var(--dim2);}"
    ".pill{display:inline-flex;align-items:center;gap:7px;padding:5px 12px;border-radius:0;"
    "font-size:11px;font-weight:600;letter-spacing:1px;text-transform:uppercase;border:1px solid;}"
    ".pill::before{content:'';width:6px;height:6px;}"
    ".pill-ok{border-color:var(--accent);color:var(--accent);background:rgba(77,124,255,.08);}"
    ".pill-ok::before{background:var(--accent);}"
    ".pill-err{border-color:#ff5555;color:#ff5555;background:rgba(255,85,85,.08);}"
    ".pill-err::before{background:#ff5555;}"
    ".dashgrid{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:16px;}"
    ".tile{background:var(--card);border:1px solid var(--border);border-radius:2px;"
    "padding:16px 8px;text-align:center;text-decoration:none;color:var(--fg);"
    "display:flex;flex-direction:column;align-items:center;gap:8px;transition:.15s;}"
    ".tile:hover{border-color:var(--accent);}"
    ".tile b{font-size:11px;font-weight:600;letter-spacing:.5px;text-transform:uppercase;"
    "white-space:nowrap;overflow:hidden;max-width:100%;}"
    ".ticon{width:38px;height:38px;border-radius:0;border:1px solid var(--border);"
    "background:var(--card2);display:flex;align-items:center;justify-content:center;font-size:17px;"
    "color:var(--accent);}"
    ".ic-blue{color:var(--accent);}"
    ".ic-green{color:#6f8fd6;}"
    ".ic-orange{color:#88a6e8;}"
    ".ic-teal{color:#5a7fd1;}"
    "details > summary{cursor:pointer;list-style:none;}"
    "details > summary::-webkit-details-marker{display:none;}"
    "details[open] .chev{transform:rotate(90deg);}"
    "table{border-collapse:collapse;width:100%;font-size:14px;}"
    "td,th{border:1px solid var(--border);padding:9px 10px;text-align:left;word-break:break-all;}"
    "th{color:var(--dim2);font-weight:600;font-size:10px;letter-spacing:1px;text-transform:uppercase;"
    "background:var(--card2);}"
    "button,.btn{background:transparent;border:1px solid var(--accent);color:var(--accent);"
    "padding:13px 18px;border-radius:0;font-family:inherit;font-size:12px;font-weight:600;"
    "letter-spacing:1px;text-transform:uppercase;cursor:pointer;transition:.15s;}"
    "button:hover,.btn:hover{background:var(--accent);color:var(--bg);}"
    ".muted{color:var(--dim2);font-size:13px;}"
    ".dim{color:var(--dim2);}"
    ".err{color:#ff5555;}"
    ".ok{color:var(--accent);}"
    ".status{padding:10px 20px;font-size:11px;letter-spacing:1px;text-transform:uppercase;}"
    ".twrap{overflow-x:auto;-webkit-overflow-scrolling:touch;}"
    ".twrap table{min-width:540px;}"
    ".twrap td,.twrap th{white-space:nowrap;}"
    ".mqcell{display:inline-block;max-width:100%;overflow:hidden;white-space:nowrap;vertical-align:bottom;}"
    ".mqcell.mqscroll > span{display:inline-block;padding-right:18px;"
    "animation:mqslide var(--mqdur,6s) ease-in-out infinite;}"
    "@keyframes mqslide{0%,15%{transform:translateX(0)}45%,55%{transform:translateX(var(--mqd,0px))}"
    "85%,100%{transform:translateX(0)}}"
    ".statshead{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;}"
    ".statshead b{font-size:12px;letter-spacing:1.5px;text-transform:uppercase;color:var(--dim2);}"
    ".statswrap{display:flex;gap:18px;overflow-x:auto;-webkit-overflow-scrolling:touch;"
    "padding-bottom:4px;}"
    ".gridcol{display:flex;flex-direction:column;}"
    ".monthrow{display:grid;grid-auto-flow:column;grid-auto-columns:12px;gap:3px;"
    "font-size:10px;color:var(--dim2);margin-bottom:4px;height:14px;overflow:visible;"
    "text-transform:uppercase;}"
    ".monthrow span{white-space:nowrap;}"
    ".sqgrid{display:grid;grid-auto-flow:column;grid-template-rows:repeat(7,12px);"
    "grid-auto-columns:12px;gap:3px;}"
    ".sq{width:12px;height:12px;border-radius:0;border:1px solid var(--border);background:var(--card2);}"
    ".sq.l1{background:#1e3360;border-color:#1e3360;}"
    ".sq.l2{background:#2d4d8f;border-color:#2d4d8f;}"
    ".sq.l3{background:var(--accent);border-color:var(--accent);}"
    ".statsside{min-width:170px;font-size:13px;line-height:1.7;color:var(--dim2);}"
    ".statsside b{display:block;font-size:22px;color:var(--accent);}"
    ".logo{color:var(--accent);font-size:7px;line-height:1.15;margin:0;overflow-x:auto;"
    "white-space:pre;}"
    "@media(min-width:420px){.logo{font-size:10px;}}"
    "#loader{display:none;position:fixed;inset:0;background:rgba(5,7,13,.85);"
    "z-index:999;align-items:center;justify-content:center;flex-direction:column;gap:14px;}"
    "#loader.show{display:flex;}"
    ".spinner{width:34px;height:34px;border-radius:50%;border:3px solid var(--border);"
    "border-top-color:var(--accent);animation:spin .7s linear infinite;}"
    "@keyframes spin{to{transform:rotate(360deg)}}"
    "#loader span{color:var(--accent);font-size:11px;letter-spacing:1px;text-transform:uppercase;}"
    "</style></head><body>"
    "<div id='loader'><div class='spinner'></div><span>WORKING...</span></div>"
    "<header><pre class='logo'>"
    "####   ###   #### #   # ##### ##### #####  ###  #   #\n"
    "#   # #   # #     #  #  #       #   #     #   #  # # \n"
    "####  ##### #     ###   ####    #   ####  #   #   #  \n"
    "#     #   # #     #  #  #       #   #     #   #  # # \n"
    "#     #   #  #### #   # #####   #   #      ###  #   #"
    "</pre>"
    "</header>"
    "<div class='status'><span id='espStatus' class='pill " +
    (String)(WiFi.status() == WL_CONNECTED ? "pill-ok'>Home Wi-Fi Connected" : "pill-err'>Home Wi-Fi Disconnected") +
    "</span></div>"
    "<nav>" +
    navLink("/", "Home", active, "home") +
    navLink("/scan", "Wi-Fi", active, "scan") +
    navLink("/ble", "Bluetooth", active, "ble") +
    navLink("/log", "Log", active, "log") +
    navLink("/gps", "GPS", active, "gps") +
    navLink("/stats", "Stats", active, "stats") +
    navLink("/wifinet", "Networks", active, "wifinet") +
    "</nav><main>" + body + "</main>"
    "<script>"
    "function showLoader(){document.getElementById('loader').classList.add('show');}"
    "function fitLongText(){"
    "document.querySelectorAll('td,th,.tile b,.longtext').forEach(function(el){"
    "if(el.dataset.mq)return;el.dataset.mq='1';"
    "if(el.children.length)return;" 
    "var txt=el.textContent;if(!txt||!txt.trim())return;"
    "var wrap=document.createElement('span');wrap.className='mqcell';"
    "var inner=document.createElement('span');inner.textContent=txt;"
    "wrap.appendChild(inner);el.textContent='';el.appendChild(wrap);"
    "var over=inner.scrollWidth-wrap.clientWidth;"
    "if(over>4){"
    "wrap.classList.add('mqscroll');"
    "wrap.style.setProperty('--mqd',(-(over+18))+'px');"
    "wrap.style.setProperty('--mqdur',Math.max(4,over/18)+'s');"  
    "}});}"
    "window.addEventListener('load',fitLongText);setTimeout(fitLongText,80);"
    "function pollStatus(){fetch('/espstatus',{cache:'no-store'}).then(function(r){return r.text();})"
    ".then(function(t){var p=document.getElementById('espStatus');if(!p)return;"
    "if(t.trim()==='1'){p.className='pill pill-ok';p.textContent='Home Wi-Fi Connected';}"
    "else{p.className='pill pill-err';p.textContent='Home Wi-Fi Disconnected';}"
    "}).catch(function(){});}"
    "pollStatus();setInterval(pollStatus,4000);"
    "</script></body></html>";
  return h;
}

String row(const String& k, const String& v) { return "<tr><th>" + k + "</th><td>" + v + "</td></tr>"; }

// Every page goes through here so the browser never serves a stale copy — without this, Safari
// can cache a page from before a reconnect and the status pill looks frozen until you force-refresh.
void sendPage(const String& title, const String& body, const String& active) {
  server.sendHeader("Cache-Control", "no-store");
  server.send(200, "text/html", shell(title, body, active));
}

// ---------- home ----------
void handleHome() {
  touchActivity();
  int clients = WiFi.softAPgetStationNum();

  String h = "<div class='dashgrid'>"
    "<a class='tile' href='/scan' onclick='showLoader()'><div class='ticon ic-blue'>&#9638;</div>"
    "<b>Wi-Fi Scan</b></a>"
    "<a class='tile' href='/ble' onclick='showLoader()'><div class='ticon ic-green'>&#9671;</div>"
    "<b>BLE Scan</b></a>"
    "<a class='tile' href='/gps' onclick='showLoader()'><div class='ticon ic-orange'>&#8982;</div>"
    "<b>GPS Tag</b></a>"
    "<a class='tile' href='/log' onclick='showLoader()'><div class='ticon ic-teal'>&#9638;</div>"
    "<b>Connect Log</b></a>"
    "</div>";

  h += "<div class='card'><div class='cardhead'><b>Hotspot</b><span class='chev'>&rsaquo;</span></div>"
       "<p class='muted' style='margin:4px 0 10px'>" + String(clients) +
       (clients == 1 ? " device connected" : " devices connected") + " to <b class='longtext'>" + AP_SSID + "</b></p>"
       "<div class='twrap'><table><tr><th>MAC</th><th>IP</th><th>Vendor</th></tr>";
  wifi_sta_list_t stations; wifi_sta_mac_ip_list_t withIp;
  if (esp_wifi_ap_get_sta_list(&stations) == ESP_OK &&
      esp_wifi_ap_get_sta_list_with_ip(&stations, &withIp) == ESP_OK) {
    for (int i = 0; i < withIp.num; i++) {
      char mac[18]; const uint8_t* m = withIp.sta[i].mac;
      snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
      h += "<tr><td>" + String(mac) + "</td><td>" + IPAddress(withIp.sta[i].ip.addr).toString() +
           "</td><td>" + vendorCell(mac) + "</td></tr>";
    }
  }
  if (clients == 0) h += "<tr><td colspan='3' class='dim'>Nobody connected yet</td></tr>";
  h += "</table></div></div>";

  h += "<div class='card'><details><summary><div class='cardhead'><b>Network Info</b>"
       "<span class='chev'>&rsaquo;</span></div></summary><div class='twrap' style='margin-top:10px'><table>";
  if (WiFi.status() == WL_CONNECTED) {
    h += row("Home IP", WiFi.localIP().toString());
    h += row("Home MAC", WiFi.macAddress());
    h += row("Gateway", WiFi.gatewayIP().toString());
    h += row("Subnet", WiFi.subnetMask().toString());
    h += row("DNS", WiFi.dnsIP().toString());
    h += row("Router BSSID", WiFi.BSSIDstr());
  } else {
    h += row("Home Wi-Fi", "<span class='err'>not connected</span>");
  }
  h += row("Hotspot IP", WiFi.softAPIP().toString());
  h += row("Hotspot MAC", WiFi.softAPmacAddress());
  h += "</table></div></details></div>";

  sendPage("PACKETFOX", h, "home");
}

// ---------- wifi scan ----------
void handleScan() {
  touchActivity();
  WiFi.scanNetworks(true);  // async, so we can animate the OLED while it runs
  unsigned long f = 0, animStart = millis();
  // keep animating a little past an instant-finishing scan so it's actually visible on the OLED
  while (WiFi.scanComplete() == WIFI_SCAN_RUNNING || millis() - animStart < 900) {
    oledDrawSine(f, 0.22f);
    f += 3;
    delay(35);
  }
  int n = WiFi.scanComplete();
  bool scanFailed = n < 0;
  if (scanFailed) n = 0;  // WIFI_SCAN_FAILED or similar
  String h = "<div class='card'><div class='twrap'><table><tr><th>SSID</th><th>BSSID</th><th>Vendor</th>"
             "<th>Ch</th><th>dBm</th><th>Security</th></tr>";
  if (scanFailed) h += "<tr><td colspan='6' class='err'>Scan failed — try again</td></tr>";
  for (int i = 0; i < n; i++) {
    String ssid = WiFi.SSID(i);
    ssid = ssid.length() == 0 ? "<span class='dim'>hidden</span>" : esc(ssid);
    bool open = WiFi.encryptionType(i) == WIFI_AUTH_OPEN;
    h += "<tr><td>" + ssid + "</td><td>" + WiFi.BSSIDstr(i) + "</td><td>" +
         vendorCell(WiFi.BSSIDstr(i)) + "</td><td>" + String(WiFi.channel(i)) + "</td><td>" +
         String(WiFi.RSSI(i)) + "</td><td>" +
         (open ? "<span class='err'>Open</span>" : "Secured") + "</td></tr>";
  }
  h += "</table></div></div><button class='btn' onclick='showLoader();location.reload()'>Rescan</button>";
  logScan("WiFi", n);
  WiFi.scanDelete();
  sendPage("PACKETFOX - Wi-Fi Scan", h, "scan");
}

// ---------- BLE scan ----------
void handleBle() {
  touchActivity();
  oledScanBurst(1200);  // BLE's scan call below blocks, so animate what we can right before it
  BLEDevice::init("");
  BLEScan* scan = BLEDevice::getScan();
  scan->setActiveScan(true);
  BLEScanResults* results = scan->start(4, false);  // 4 second scan
  int foundCount = results ? results->getCount() : 0;  // start() can return null on a failed scan — don't crash on it
  String h = "<div class='card'><div class='twrap'><table><tr><th>Name</th><th>Type (best guess)</th>"
             "<th>Address</th><th>RSSI</th></tr>";
  if (!results) {
    h += "<tr><td colspan='4' class='err'>Scan failed — try again</td></tr>";
  }
  for (int i = 0; i < foundCount; i++) {
    BLEAdvertisedDevice d = results->getDevice(i);
    String name = d.haveName() ? esc(String(d.getName().c_str())) : "<span class='dim'>unnamed</span>";
    h += "<tr><td>" + name + "</td><td>" + bleGuess(d) + "</td><td>" +
         String(d.getAddress().toString().c_str()) + "</td><td>" + String(d.getRSSI()) + "</td></tr>";
  }
  h += "</table></div></div><button class='btn' onclick='showLoader();location.reload()'>Rescan</button>"
       "<p class='muted'>Type guesses are pattern matches (name, UUID or manufacturer ID), not proof — "
       "an HC-05 module could just be someone's Arduino project, and names can be changed.</p>";
  logScan("BLE", foundCount);
  if (results) scan->clearResults();
  sendPage("PACKETFOX - BLE Scan", h, "ble");
}

// ---------- persisted connect log ----------
void logConnection(const uint8_t* mac) {
  char buf[18];
  snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  File f = LittleFS.open(LOG_FILE, "a");
  if (f) { f.printf("%lu,%s\n", millis() / 1000, buf); f.close(); }
}

void handleLog() {
  touchActivity();
  String h = "<div class='card'><div class='twrap'><table><tr><th>Seconds since boot</th><th>MAC</th><th>Vendor</th></tr>";
  File f = LittleFS.open(LOG_FILE, "r");
  if (f) {
    while (f.available()) {
      String line = f.readStringUntil('\n'); line.trim();
      if (line.length() == 0) continue;
      int comma = line.indexOf(',');
      String t = line.substring(0, comma), mac = line.substring(comma + 1);
      h += "<tr><td>" + t + "</td><td>" + mac + "</td><td>" + vendorCell(mac) + "</td></tr>";
    }
    f.close();
  }
  h += "</table></div></div><button class='btn' onclick=\"showLoader();fetch('/clearlog').then(()=>location.reload())\">Clear log</button>";
  sendPage("PACKETFOX - Connect Log", h, "log");
}
void handleClearLog() { touchActivity(); LittleFS.remove(LOG_FILE); server.send(200, "text/plain", "ok"); }

// Tiny polled endpoint so the "Home Wi-Fi Connected" pill stays live without a full page reload —
// a page you leave open for a while (or one loaded right before a reconnect) now actually updates.
void handleEspStatus() {
  server.sendHeader("Cache-Control", "no-store");
  server.send(200, "text/plain", WiFi.status() == WL_CONNECTED ? "1" : "0");
}

// ---------- GPS tag: uses the PHONE's own GPS via the browser, no module needed ----------
void handleGps() {
  touchActivity();
  String h = "<div class='card'><p>Uses your phone's own location (never leaves your phone "
    "unless you tap Save).</p><div id='out' class='muted'>Press the button.</div>"
    "<p><button class='btn' onclick='getLoc()'>Get my location</button> "
    "<button class='btn' onclick='save()'>Save to log</button></p>"
    "<p class='muted'>If you see a permission error, your browser is blocking location on this "
    "plain http:// page (common on Chrome). Try Safari, or enter coordinates manually below.</p>"
    "</div>"
    "<div class='card'><p class='muted'>Manual entry (e.g. from Google Maps: long-press a point, "
    "copy the two numbers shown)</p>"
    "<p><input id='mlat' placeholder='Latitude' style='width:46%;padding:10px;background:var(--card);"
    "color:var(--fg);border:1px solid var(--border);border-radius:6px;font-family:inherit;'> "
    "<input id='mlon' placeholder='Longitude' style='width:46%;padding:10px;background:var(--card);"
    "color:var(--fg);border:1px solid var(--border);border-radius:6px;font-family:inherit;'></p>"
    "<button class='btn' onclick='saveManual()'>Save manual entry</button></div>"
    "<script>var last=null;"
    "function getLoc(){navigator.geolocation.getCurrentPosition(function(p){"
    "last=p.coords;var o=document.getElementById('out');o.className='';"
    "o.innerText='Lat '+p.coords.latitude.toFixed(5)+', Lon '+p.coords.longitude.toFixed(5)+"
    "', +/-'+Math.round(p.coords.accuracy)+'m';},function(e){"
    "var o=document.getElementById('out');o.className='err';"
    "o.innerText='Location error: '+e.message;});}"
    "function save(){if(!last){alert('Get a location first');return;}"
    "fetch('/gpslog?lat='+last.latitude+'&lon='+last.longitude).then(()=>alert('Saved'));}"
    "function saveManual(){var lat=document.getElementById('mlat').value,"
    "lon=document.getElementById('mlon').value;"
    "if(!lat||!lon){alert('Enter both numbers first');return;}"
    "fetch('/gpslog?lat='+encodeURIComponent(lat)+'&lon='+encodeURIComponent(lon))"
    ".then(()=>alert('Saved'));}"
    "</script>";
  sendPage("PACKETFOX - GPS Tag", h, "gps");
}
void handleGpsLog() {
  touchActivity();
  lastLat = server.arg("lat");
  lastLon = server.arg("lon");
  File f = LittleFS.open("/gps_log.csv", "a");
  if (f) { f.printf("%lu,%s,%s\n", millis() / 1000, lastLat.c_str(), lastLon.c_str()); f.close(); }
  server.send(200, "text/plain", "ok");
}

// ---------- saved Wi-Fi networks: connect anywhere without reflashing ----------
// Tries each saved network in turn (~8s apiece) until one connects. On first boot ever,
// seeds the list with HOME_SSID/HOME_PASS above, but only if HOME_SSID has been filled in.
void connectHomeWifi() {
  if (strlen(HOME_SSID) > 0 && !LittleFS.exists(WIFI_LIST_FILE)) {
    File seed = LittleFS.open(WIFI_LIST_FILE, "w");
    if (seed) { seed.printf("%s|%s\n", HOME_SSID, HOME_PASS); seed.close(); }
  }
  File f = LittleFS.open(WIFI_LIST_FILE, "r");
  if (!f) return;
  while (f.available()) {
    String line = f.readStringUntil('\n'); line.trim();
    if (!line.length()) continue;
    int sep = line.indexOf('|');
    if (sep < 0) continue;
    String ssid = line.substring(0, sep), pass = line.substring(sep + 1);
    Serial.print("Trying Wi-Fi: "); Serial.println(ssid);
    WiFi.begin(ssid.c_str(), pass.c_str());
    unsigned long start = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - start < 8000) delay(250);
    if (WiFi.status() == WL_CONNECTED) { f.close(); return; }
  }
  f.close();
}

void handleWifiNetworks() {
  touchActivity();
  String h = "<div class='card'><div class='cardhead'><b>Saved Wi-Fi Networks</b></div>"
    "<div class='twrap'><table><tr><th>#</th><th>SSID</th><th></th></tr>";
  int i = 0;
  File f = LittleFS.open(WIFI_LIST_FILE, "r");
  if (f) {
    while (f.available()) {
      String line = f.readStringUntil('\n'); line.trim();
      if (!line.length()) continue;
      int sep = line.indexOf('|');
      String ssid = sep >= 0 ? line.substring(0, sep) : line;
      bool isCurrent = WiFi.status() == WL_CONNECTED && WiFi.SSID() == ssid;
      h += "<tr><td>" + String(i) + "</td><td>" + esc(ssid) +
           (isCurrent ? " <span class='ok'>&bull; active</span>" : "") + "</td><td>"
           "<button class='btn' onclick=\"showLoader();fetch('/wifi-connect?i=" + String(i) +
           "').then(()=>location.reload())\">Connect</button> "
           "<button class='btn' onclick=\"showLoader();fetch('/wifi-delete?i=" + String(i) +
           "').then(()=>location.reload())\">Remove</button></td></tr>";
      i++;
    }
    f.close();
  }
  if (i == 0) h += "<tr><td colspan='3' class='dim'>None saved yet</td></tr>";
  h += "</table></div></div>";

  h += "<div class='card'><div class='cardhead'><b>Add a network</b></div>"
    "<p><input id='nssid' placeholder='SSID' style='width:100%;padding:10px;margin-bottom:8px;"
    "background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;"
    "font-family:inherit;'>"
    "<input id='npass' type='password' placeholder='Password' style='width:100%;padding:10px;"
    "background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;"
    "font-family:inherit;'></p>"
    "<button class='btn' onclick='addNet()'>Save network</button></div>"
    "<script>function addNet(){var s=document.getElementById('nssid').value,"
    "p=document.getElementById('npass').value;"
    "if(!s){alert('Enter an SSID first');return;}"
    "showLoader();"
    "fetch('/wifi-add?ssid='+encodeURIComponent(s)+'&pass='+encodeURIComponent(p))"
    ".then(()=>location.reload());}</script>";

  h += "<p class='muted'>Tap Connect next to a saved network to switch to it directly (~8s), without "
    "probing every other saved network first. Currently on: " +
    (String)(WiFi.status() == WL_CONNECTED ? "<b class='longtext'>" + esc(WiFi.SSID()) + "</b>" : "<span class='err'>not connected</span>") +
    "</p>";

  sendPage("PACKETFOX - Wi-Fi Networks", h, "wifinet");
}

void handleWifiAdd() {
  touchActivity();
  String ssid = server.arg("ssid"), pass = server.arg("pass");
  ssid.replace("|", ""); ssid.replace("\n", "");  // keep the delimiter/newline out of the stored fields
  pass.replace("|", ""); pass.replace("\n", "");
  if (ssid.length()) {
    File f = LittleFS.open(WIFI_LIST_FILE, "a");
    if (f) { f.printf("%s|%s\n", ssid.c_str(), pass.c_str()); f.close(); }
  }
  server.send(200, "text/plain", "ok");
}

void handleWifiDelete() {
  touchActivity();
  int target = server.arg("i").toInt();
  String kept = "";
  int i = 0;
  File f = LittleFS.open(WIFI_LIST_FILE, "r");
  if (f) {
    while (f.available()) {
      String line = f.readStringUntil('\n'); line.trim();
      if (!line.length()) continue;
      if (i != target) kept += line + "\n";
      i++;
    }
    f.close();
  }
  File out = LittleFS.open(WIFI_LIST_FILE, "w");
  if (out) { out.print(kept); out.close(); }
  server.send(200, "text/plain", "ok");
}

// Connects straight to one specific saved network by index — skips probing every other
// saved network first, unlike the boot-time connectHomeWifi() loop.
void handleWifiConnectOne() {
  touchActivity();
  int target = server.arg("i").toInt();
  String ssid, pass;
  int i = 0;
  File f = LittleFS.open(WIFI_LIST_FILE, "r");
  if (f) {
    while (f.available()) {
      String line = f.readStringUntil('\n'); line.trim();
      if (!line.length()) continue;
      if (i == target) {
        int sep = line.indexOf('|');
        if (sep >= 0) { ssid = line.substring(0, sep); pass = line.substring(sep + 1); }
      }
      i++;
    }
    f.close();
  }
  if (ssid.length()) {
    WiFi.disconnect();
    WiFi.begin(ssid.c_str(), pass.c_str());
    unsigned long start = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - start < 8000) delay(250);
    if (WiFi.status() == WL_CONNECTED && !timeSynced) {
      configTime(4 * 3600, 0, "pool.ntp.org", "time.nist.gov");
      struct tm ti;
      timeSynced = getLocalTime(&ti, 8000);
    }
  }
  server.send(200, "text/plain", "ok");
}

// ---------- persisted scan log (for the Wardrive Stats page) ----------
// Logs one line per Wi-Fi/BLE scan: date,time,type,result_count,lat,lon
// lat/lon come from the last GPS fix saved on the GPS Tag page (blank if none yet).
// Always logs now, even with no clock synced — a field session with no home Wi-Fi in range
// still gets its scans recorded, tagged with time-since-boot instead of a real date.
void logScan(const char* type, int count) {
  struct tm ti;
  char datebuf[11], timebuf[12];
  if (timeSynced && getLocalTime(&ti, 200)) {
    strftime(datebuf, sizeof(datebuf), "%Y-%m-%d", &ti);
    strftime(timebuf, sizeof(timebuf), "%H:%M:%S", &ti);
  } else {
    unsigned long s = millis() / 1000;
    snprintf(datebuf, sizeof(datebuf), "boot");
    snprintf(timebuf, sizeof(timebuf), "+%luh%02lum", s / 3600, (s / 60) % 60);
  }
  File f = LittleFS.open(SCAN_LOG_FILE, "a");
  if (f) {
    f.printf("%s,%s,%s,%d,%s,%s\n", datebuf, timebuf, type, count, lastLat.c_str(), lastLon.c_str());
    f.close();
  }
}

// Sets the clock from the browser's own time — lets Wardrive Stats date-stamp scans properly
// even with no internet/NTP available, as long as you set it once while you have the page open.
void handleSetClock() {
  touchActivity();
  long epoch = server.arg("epoch").toInt();
  if (epoch > 0) {
    struct timeval tv = { .tv_sec = epoch, .tv_usec = 0 };
    settimeofday(&tv, NULL);
    configTime(4 * 3600, 0, "", "");  // apply the UTC+4 Dubai offset without needing NTP
    timeSynced = true;
  }
  server.send(200, "text/plain", "ok");
}

// ---------- Wardrive Stats: a GitHub-style activity grid of scans by day ----------
void handleStats() {
  touchActivity();
  const int WEEKS = 26, DAYS = WEEKS * 7;
  // static: these are too big for the web server task's stack, so they live in fixed memory instead
  static int counts[400];
  memset(counts, 0, sizeof(counts));  // counts[0] = oldest day in range ... counts[DAYS-1] = today
  int totalScans = 0, activeDays = 0;
  String recentRows = "";

  struct tm nowTi;
  bool haveClock = timeSynced && getLocalTime(&nowTi, 200);
  time_t todayMidnight = 0, gridStart = 0;
  if (haveClock) {
    nowTi.tm_hour = 12; nowTi.tm_min = 0; nowTi.tm_sec = 0;  // noon avoids DST edge issues
    todayMidnight = mktime(&nowTi);
    int wday = nowTi.tm_wday;                 // 0=Sunday
    gridStart = todayMidnight - (time_t)(DAYS - 7 + wday) * 86400;  // back up to a Sunday
  }

  int loggedTotal = 0;  // every logged scan, dated or not — shown even with no clock synced
  // collect lines so the recent-activity table can show newest first — runs regardless of
  // clock state, so field sessions with no home Wi-Fi still show up here
  File f = LittleFS.open(SCAN_LOG_FILE, "r");
  if (f) {
    static String lines[150];
    int n = 0;
    while (f.available() && n < 150) {
      String line = f.readStringUntil('\n'); line.trim();
      if (line.length()) lines[n++] = line;
    }
    f.close();
    loggedTotal = n;
    for (int i = n - 1; i >= 0 && i >= n - 25; i--) {
      int c1 = lines[i].indexOf(','), c2 = lines[i].indexOf(',', c1 + 1);
      int c3 = lines[i].indexOf(',', c2 + 1), c4 = lines[i].indexOf(',', c3 + 1);
      int c5 = lines[i].indexOf(',', c4 + 1);
      String date = lines[i].substring(0, c1), time_ = lines[i].substring(c1 + 1, c2);
      String type = lines[i].substring(c2 + 1, c3), cnt = lines[i].substring(c3 + 1, c4);
      String lat = lines[i].substring(c4 + 1, c5), lon = lines[i].substring(c5 + 1);
      String loc = (lat.length() && lon.length()) ? (lat + ", " + lon) : "<span class='dim'>no location tagged</span>";
      recentRows += "<tr><td>" + date + " " + time_ + "</td><td>" + type + "</td><td>" +
                     cnt + "</td><td>" + loc + "</td></tr>";
    }
    if (haveClock) {
      for (int i = 0; i < n; i++) {
        struct tm lt = {};
        int y, mo, d;
        if (sscanf(lines[i].c_str(), "%d-%d-%d", &y, &mo, &d) == 3) {
          lt.tm_year = y - 1900; lt.tm_mon = mo - 1; lt.tm_mday = d; lt.tm_hour = 12;
          time_t t = mktime(&lt);
          long idx = (t - gridStart) / 86400;
          if (idx >= 0 && idx < DAYS) {
            if (counts[idx] == 0) activeDays++;
            counts[idx]++;
            totalScans++;
          }
        }
      }
    }
  }

  // build the square grid, column-major (each column = one week, Sun at top)
  String squares = "";
  for (int i = 0; i < DAYS; i++) {
    int c = counts[i];
    const char* lvl = c == 0 ? "" : c == 1 ? " l1" : c <= 3 ? " l2" : " l3";
    squares += "<div class='sq" + String(lvl) + "'></div>";
  }
  // month labels placed above the column where each month begins
  String monthLabels = "";
  if (haveClock) {
    int lastMonth = -1;
    for (int i = 0; i < DAYS; i += 7) {
      time_t t = gridStart + (time_t)i * 86400;
      struct tm* lt = localtime(&t);
      if (lt->tm_mon != lastMonth) {
        const char* names[] = {"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
        monthLabels += "<span>" + String(names[lt->tm_mon]) + "</span>";
        lastMonth = lt->tm_mon;
      } else {
        monthLabels += "<span></span>";
      }
    }
  }

  String h = "<div class='card'><div class='cardhead'><b>Wardrive Stats</b>"
             "<span class='chev'>&rsaquo;</span></div>";
  if (!haveClock) {
    h += "<p class='muted'>No clock synced yet, so today's scans aren't placed on the calendar grid "
         "below — but they're still being logged (" + String(loggedTotal) + " so far) and listed in the "
         "table. Connect to a network with internet access to sync automatically, or set the clock "
         "by hand right now:</p>"
         "<p><input type='datetime-local' id='clockInput' style='padding:10px;background:var(--bg);"
         "color:var(--fg);border:1px solid var(--border);border-radius:6px;font-family:inherit;'> "
         "<button class='btn' onclick='setClock()'>Set clock</button></p>"
         "<script>function setClock(){var v=document.getElementById('clockInput').value;"
         "if(!v){alert('Pick a date and time first');return;}"
         "var epoch=Math.floor(new Date(v).getTime()/1000);"
         "showLoader();fetch('/set-clock?epoch='+epoch).then(()=>location.reload());}</script>";
  } else {
    h += "<div class='statswrap'><div class='gridcol'>"
         "<div class='monthrow'>" + monthLabels + "</div>"
         "<div class='sqgrid'>" + squares + "</div></div>"
         "<div class='statsside'><b>" + String(totalScans) + "</b>scans logged<br>"
         + String(activeDays) + " active day" + (activeDays == 1 ? "" : "s") + "<br>"
         "<span class='muted'>Last " + String(WEEKS) + " weeks</span><br>" +
         (totalScans == 0 ? "<span class='dim'>No scans in the last " + String(WEEKS) + " weeks</span>" : "") +
         "</div></div>";
  }
  h += "</div>";

  h += "<div class='card'><div class='twrap'><table><tr><th>When</th><th>Type</th><th>Results</th>"
       "<th>Location</th></tr>" + (recentRows.length() ? recentRows :
       "<tr><td colspan='4' class='dim'>No scans logged yet — visit Wi-Fi Scan or BLE Scan</td></tr>") +
       "</table></div></div>";
  h += "<p class='muted'>Tip: tag your location on the GPS Tag page before scanning, and future scans "
       "will be stamped with it.</p>";
  sendPage("PACKETFOX - Wardrive Stats", h, "stats");
}

// ---------- OLED: boot splash (vertical ASCII letters) + live status screen ----------
// Panel is rotated 90° (see U8G2_R1 above), so the banner is stacked letter-by-letter
// top-to-bottom instead of spelled out left-to-right — reads correctly once the case
// is rotated to match.
const char* OLED_LETTERS[9][5] = {
  {"####.", "#...#", "####.", "#....", "#...."},   // P
  {".###.", "#...#", "#####", "#...#", "#...#"},   // A
  {".####", "#....", "#....", "#....", ".####"},   // C
  {"#...#", "#..#.", "###..", "#..#.", "#...#"},   // K
  {"#####", "#....", "####.", "#....", "#####"},   // E
  {"#####", "..#..", "..#..", "..#..", "..#.."},   // T
  {"#####", "#....", "####.", "#....", "#...."},   // F
  {".###.", "#...#", "#...#", "#...#", ".###."},   // O
  {"#...#", ".#.#.", "..#..", ".#.#.", "#...#"},    // X
};

// Splash: "PACKETFOX" drawn as one solid-block glyph per row, stacked vertically to
// fill the full 128px height — static, no scrolling.
void oledSplash() {
  const int blockW = 6, blockH = 2, pitch = 14;  // 9 letters * 14 = 126, ~fills the 128px panel
  int xOffset = (OLED_WIDTH - 5 * blockW) / 2;

  u8g2.clearBuffer();
  for (int letter = 0; letter < 9; letter++) {
    int yBase = letter * pitch;
    for (int row = 0; row < 5; row++) {
      for (int c = 0; c < 5; c++) {
        if (OLED_LETTERS[letter][row][c] == '#') {
          u8g2.drawBox(xOffset + c * blockW, yBase + row * blockH, blockW, blockH);
        }
      }
    }
  }
  u8g2.sendBuffer();
  delay(2500);
}

// Status: a small terminal-style readout pinned to the top of the screen — short lines that
// fit the 64px portrait width at a legible font size without wrapping, with a CPU/RAM readout
// at the bottom.
void oledUpdateStatus() {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_5x8_tr);

  int clients = WiFi.softAPgetStationNum();
  String l1 = ">DEVICES: " + String(clients);
  String l2 = ">" + WiFi.softAPIP().toString();
  String l3 = ">WIFI: " + String(WiFi.status() == WL_CONNECTED ? "OK" : "--");
  String l4 = ">CPU: " + String((int)cpuLoadPct) + "%";
  String l5 = ">RAM: " + String((int)ramUsedPct()) + "%";

  u8g2.drawStr(2, 10, l1.c_str());
  u8g2.drawStr(2, 22, l2.c_str());
  u8g2.drawStr(2, 34, l3.c_str());
  u8g2.drawStr(2, 114, l4.c_str());  // CPU/RAM pinned to the bottom, opposite the top status block
  u8g2.drawStr(2, 126, l5.c_str());

  u8g2.sendBuffer();
}

// Shared sine-wave drawing: freq controls wavelength (higher = tighter wave).
// Traveling along the long (128px) axis — now OLED_HEIGHT, since the panel is rotated into
// portrait — keeps the same look and proportions the wave had before that rotation; letting it
// travel along the short 64px axis instead squashed it down to a fraction of its old span.
// Connects each point to the next with a line segment — at tight wavelengths the slope
// between adjacent rows gets steep enough that plain per-row dots leave visible gaps.
void oledDrawSine(unsigned long frame, float freq) {
  u8g2.clearBuffer();
  int prevX = -1;
  for (int y = 0; y < OLED_HEIGHT; y++) {
    float phase = (y + (float)frame) * freq;
    int x = (OLED_WIDTH / 2) + (int)((OLED_WIDTH / 2 - 2) * sinf(phase));
    if (prevX >= 0) u8g2.drawLine(prevX, y - 1, x, y);
    prevX = x;
  }
  u8g2.sendBuffer();
}

// ---------- idle screensaver: a sine wave spanning the full screen height ----------
void oledIdleSine(unsigned long frame) { oledDrawSine(frame, 0.15f); }

// ---------- scanning indicator: faster scroll, tighter wavelength ----------
// WiFi scans animate for their whole (async) duration; BLE's blocking 4s scan can't be
// interrupted to draw mid-scan, so it gets a quick burst of the fast wave right as it starts.
void oledScanBurst(unsigned long ms) {
  unsigned long start = millis();
  unsigned long f = 0;
  while (millis() - start < ms) {
    oledDrawSine(f, 0.22f);
    f += 3;       // still faster than idle's 0.15f/no-advance wave, but no longer strobes
    delay(35);
  }
}

void onWiFiEvent(WiFiEvent_t event, WiFiEventInfo_t info) {
  if (event == ARDUINO_EVENT_WIFI_AP_STACONNECTED) {
    logConnection(info.wifi_ap_staconnected.mac);
    touchActivity();
    statusFlashUntil = millis() + CONNECT_FLASH_MS;  // brief status-page notice for the new connection
  }
}

void setup() {
  Serial.begin(115200);
  pinMode(BOOT_BUTTON_PIN, INPUT_PULLUP);
  Wire.begin(OLED_SDA_PIN, OLED_SCL_PIN);
  u8g2.begin();
  oledSplash();

  LittleFS.begin(true);
  WiFi.onEvent(onWiFiEvent);
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(AP_SSID, AP_PASS);
  connectHomeWifi();  // tries every network saved in /wifi_list.csv

  Serial.print("Hotspot: "); Serial.println(WiFi.softAPIP());
  Serial.print("Home:    "); Serial.println(WiFi.localIP());

  if (WiFi.status() == WL_CONNECTED) {
    configTime(4 * 3600, 0, "pool.ntp.org", "time.nist.gov");  // UTC+4, no DST (Dubai)
    struct tm ti;
    timeSynced = getLocalTime(&ti, 8000);  // wait up to 8s for the first sync
  }

  server.on("/", handleHome);
  server.on("/scan", handleScan);
  server.on("/ble", handleBle);
  server.on("/log", handleLog);
  server.on("/clearlog", handleClearLog);
  server.on("/gps", handleGps);
  server.on("/gpslog", handleGpsLog);
  server.on("/stats", handleStats);
  server.on("/set-clock", handleSetClock);
  server.on("/wifinet", handleWifiNetworks);
  server.on("/wifi-add", handleWifiAdd);
  server.on("/wifi-delete", handleWifiDelete);
  server.on("/wifi-connect", handleWifiConnectOne);
  server.on("/espstatus", handleEspStatus);
  server.begin();

  calibrateIdleLoopRate();  // baseline for the OLED's CPU% readout, taken before real traffic arrives
  lastCpuSample = millis();
}

bool oledShowingStatusLast = false;  // tracks the previous frame's mode, to catch the moment it changes

void loop() {
  server.handleClient();
  checkBootButton();

  cpuLoopCounter++;
  unsigned long now = millis();
  if (now - lastCpuSample >= 1000) {
    float hz = cpuLoopCounter * 1000.0f / (now - lastCpuSample);
    float pct = 100.0f * (1.0f - (hz / idleLoopHz));
    cpuLoadPct = pct < 0 ? 0 : (pct > 100 ? 100 : pct);
    cpuLoopCounter = 0;
    lastCpuSample = now;
  }

  bool showStatus = (millis() < statusFlashUntil) || manualShowStatus;  // brief connect notice, else BOOT's choice

  // Switching modes (sine <-> status) forces an immediate redraw instead of waiting out the
  // slower screen's refresh interval — previously, going from the fast-refreshing sine wave
  // (40ms) into the status screen (1000ms) could sit on the old frame for up to ~1s, since
  // lastOledRefresh had just been set a moment earlier by the sine wave's own redraw.
  if (showStatus != oledShowingStatusLast) {
    oledShowingStatusLast = showStatus;
    lastOledRefresh = 0;
  }

  if (now - lastOledRefresh > (showStatus ? 1000 : 40)) {  // 1fps for the status screen, ~25fps animating
    if (showStatus) oledUpdateStatus();
    else oledIdleSine(now / 40);
    lastOledRefresh = now;
  }
}
