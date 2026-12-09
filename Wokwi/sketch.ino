
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <Keypad.h>
#include <time.h>
#include "aws_certs.h"

#define PIR_PIN 13
#define DOOR_PIN 12
#define WINDOW_PIN 14

const char* WIFI_SSID = "Wokwi-GUEST";
const char* WIFI_PASSWORD = "";

const char* AWS_ENDPOINT = "ae1t3033kzrta-ats.iot.us-east-1.amazonaws.com";
const char* MQTT_TOPIC = "smarthome/security";
const char* CLIENT_ID = "ESP32_SmartHome_Security";

WiFiClientSecure secureClient;
PubSubClient mqttClient(secureClient);

// Keypad configuration
const byte ROWS = 4;
const byte COLS = 4;

char keys[ROWS][COLS] = {
  {'1', '2', '3', 'A'},
  {'4', '5', '6', 'B'},
  {'7', '8', '9', 'C'},
  {'*', '0', '#', 'D'}
};

byte rowPins[ROWS] = {23, 22, 21, 19};
byte colPins[COLS] = {18, 17, 16, 25};

Keypad keypad = Keypad(
  makeKeymap(keys),
  rowPins,
  colPins,
  ROWS,
  COLS
);

// PIN authentication
const String CORRECT_PIN = "1234";
String enteredPIN = "";

int failedAttempts = 0;

bool accessAuthorized = false;
bool authorizedDoorSession = false;

unsigned long authorizationTime = 0;
const unsigned long AUTH_DURATION = 30000;

// Previous sensor states
bool previousMotion = false;
bool previousDoor = false;
bool previousWindow = false;

// Wi-Fi connection
void connectWiFi() {
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  Serial.print("Connecting to WiFi");

  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }

  Serial.println("\nWiFi connected!");
  Serial.print("IP Address: ");
  Serial.println(WiFi.localIP());
}

// Time synchronization for TLS
void synchronizeTime() {
  configTime(0, 0, "pool.ntp.org", "time.google.com");

  Serial.print("Synchronizing time");

  while (time(nullptr) < 1700000000) {
    delay(500);
    Serial.print(".");
  }

  Serial.println("\nTime synchronized!");
}

// AWS MQTT connection
void connectMQTT() {
  while (!mqttClient.connected()) {
    Serial.print("Connecting to AWS IoT Core...");

    if (mqttClient.connect(CLIENT_ID)) {
      Serial.println(" MQTT Connected!");
    } else {
      Serial.print(" Failed, state = ");
      Serial.println(mqttClient.state());
      delay(3000);
    }
  }
}

// Publish security event
bool publishEvent(String eventType, bool intrusion) {

  String message = "{\"intrusion\":";
  message += intrusion ? "true" : "false";

  message += ",\"device\":\"ESP32_SmartHome_Security\",";
  message += "\"event\":\"" + eventType + "\"}";

  Serial.print("Event type: ");
  Serial.println(eventType);

  Serial.print("Publishing MQTT message: ");
  Serial.println(message);

  if (mqttClient.publish(MQTT_TOPIC, message.c_str())) {
    Serial.println("MQTT message published successfully!");
    return true;
  }

  Serial.println("MQTT publication failed!");
  return false;
}

// PIN verification
void handleKeypad() {

  char key = keypad.getKey();

  if (!key) {
    return;
  }

  // Enter PIN digits
  if (key >= '0' && key <= '9') {

    if (enteredPIN.length() < 8) {
      enteredPIN += key;
      Serial.print("*");
    }

  // Clear entered PIN
  } else if (key == '*') {

    enteredPIN = "";
    Serial.println("\nPIN cleared");

  // Validate PIN
  } else if (key == '#') {

    if (enteredPIN == CORRECT_PIN) {

      Serial.println("\nCorrect PIN!");
      Serial.println("ACCESS AUTHORIZED");
      Serial.println("Open the door within 30 seconds");

      accessAuthorized = true;
      authorizationTime = millis();
      failedAttempts = 0;

    } else {

      Serial.println("\nIncorrect PIN!");
      Serial.println("ACCESS DENIED");

      accessAuthorized = false;
      failedAttempts++;

      Serial.print("Failed attempts: ");
      Serial.println(failedAttempts);

      if (failedAttempts >= 3) {

        Serial.println("CRITICAL SECURITY ALERT!");

        publishEvent("multiple_failed_attempts", true);

      } else {

        publishEvent("invalid_pin", true);
      }
    }

    enteredPIN = "";
  }
}

void setup() {

  Serial.begin(115200);

  pinMode(PIR_PIN, INPUT);
  pinMode(DOOR_PIN, INPUT_PULLUP);
  pinMode(WINDOW_PIN, INPUT_PULLUP);

  Serial.println("Smart Home Security System Started");

  connectWiFi();
  synchronizeTime();

  secureClient.setCACert(AWS_ROOT_CA);
  secureClient.setCertificate(AWS_DEVICE_CERT);
  secureClient.setPrivateKey(AWS_PRIVATE_KEY);

  mqttClient.setServer(AWS_ENDPOINT, 8883);
  mqttClient.setBufferSize(512);

  mqttClient.setKeepAlive(60);
  mqttClient.setSocketTimeout(10);

  connectMQTT();

  Serial.println("System Armed");
  Serial.println("Enter PIN followed by #");
}

void loop() {

  if (WiFi.status() != WL_CONNECTED) {
    connectWiFi();
  }

  if (!mqttClient.connected()) {
    connectMQTT();
  }

  mqttClient.loop();

  // Check authorization expiration
  if (accessAuthorized &&
      millis() - authorizationTime >= AUTH_DURATION) {

    accessAuthorized = false;

    Serial.println("Authorization expired");
    Serial.println("System Armed");
  }

  // Read keypad
  handleKeypad();

  // Read sensors
  bool motionDetected = digitalRead(PIR_PIN);
  bool doorOpened = (digitalRead(DOOR_PIN) == LOW);
  bool windowOpened = (digitalRead(WINDOW_PIN) == LOW);

  // Detect new sensor activations
  bool newMotion = motionDetected && !previousMotion;
  bool newDoor = doorOpened && !previousDoor;
  bool newWindow = windowOpened && !previousWindow;

  // Authorized door opening
  if (newDoor && accessAuthorized) {

    Serial.println("AUTHORIZED DOOR OPENING");

    publishEvent("authorized_access", false);

    accessAuthorized = false;
    authorizedDoorSession = true;
  }

  // Rearm after authorized door closure
  if (!doorOpened && previousDoor &&
      authorizedDoorSession) {

    authorizedDoorSession = false;

    Serial.println("Door closed");
    Serial.println("System Armed");
  }

  // Identify suspicious sensor states
  bool suspiciousMotion =
      motionDetected &&
      !accessAuthorized &&
      !authorizedDoorSession;

  bool suspiciousDoor =
      doorOpened && !authorizedDoorSession;

  // Window remains permanently monitored
  bool suspiciousWindow = windowOpened;

  bool newIntrusion =
      (newMotion && suspiciousMotion) ||
      (newDoor && suspiciousDoor) ||
      newWindow;

  if (newIntrusion) {

    Serial.println("INTRUSION DETECTED!");

    String eventType;

    if (suspiciousMotion &&
        suspiciousDoor &&
        suspiciousWindow) {

      eventType = "motion_door_window";

    } else if (suspiciousMotion && suspiciousDoor) {

      eventType = "motion_and_door_opened";

    } else if (suspiciousMotion && suspiciousWindow) {

      eventType = "motion_and_window_opened";

    } else if (suspiciousDoor && suspiciousWindow) {

      eventType = "door_and_window_opened";

    } else if (suspiciousDoor) {

      eventType = "unauthorized_door_opening";

    } else if (suspiciousWindow) {

      eventType = "window_opened";

    } else {

      eventType = "motion_detected";
    }

    publishEvent(eventType, true);
  }

  previousMotion = motionDetected;
  previousDoor = doorOpened;
  previousWindow = windowOpened;

  delay(10);
}
