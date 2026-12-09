
import json
import boto3
import uuid
from datetime import datetime, timezone

sns = boto3.client("sns")
dynamodb = boto3.resource("dynamodb")

SNS_TOPIC_ARN = "arn:aws:sns:us-east-1:776821778017:SmartHomeSecurityAlerts"
TABLE_NAME = "SmartHomeSecurityEvents"

table = dynamodb.Table(TABLE_NAME)


# Rule-based risk classification
def classify_risk(event_type, intrusion):

    if event_type == "authorized_access" and intrusion is False:
        return "INFO"

    elif event_type in [
        "invalid_pin",
        "motion_detected"
    ]:
        return "MEDIUM"

    elif event_type in [
        "door_opened",
        "unauthorized_door_opening",
        "window_opened"
    ]:
        return "HIGH"

    elif event_type in [
        "multiple_failed_attempts",
        "motion_door_window",
        "motion_and_door_opened",
        "motion_and_window_opened",
        "door_and_window_opened"
    ]:
        return "CRITICAL"

    else:
        return "UNKNOWN"


# Notification messages
def get_notification(event_type, severity):

    messages = {
        "authorized_access":
            "The door has been opened using a valid PIN.",

        "invalid_pin":
            "An incorrect PIN has been entered.",

        "multiple_failed_attempts":
            "At least three consecutive incorrect PIN attempts detected.",

        "motion_detected":
            "Suspicious movement detected inside the house.",

        "door_opened":
            "Door opening detected.",

        "unauthorized_door_opening":
            "The door has been opened without authorization.",

        "window_opened":
            "Window opening detected.",

        "motion_and_door_opened":
            "Suspicious movement and door opening detected.",

        "motion_and_window_opened":
            "Suspicious movement and window opening detected.",

        "door_and_window_opened":
            "Door and window openings detected.",

        "motion_door_window":
            "Movement, door and window openings detected."
    }

    if severity == "INFO":
        subject = "Smart Home - Authorized Access"

    elif severity == "UNKNOWN":
        subject = "Smart Home - Unclassified Security Event"

    else:
        subject = f"Smart Home - {severity} Security Alert"

    message = messages.get(
        event_type,
        "Unclassified security event received."
    )

    return subject, message


def lambda_handler(event, context):

    print("Received event:", json.dumps(event))

    event_type = event.get("event", "unknown")
    intrusion = event.get("intrusion")

    # Validate incoming event
    if not isinstance(intrusion, bool):
        raise ValueError("Invalid intrusion field")

    if (event_type == "authorized_access") != (intrusion is False):
        raise ValueError("Inconsistent security event")

    event_id = str(uuid.uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()

    # Classify the event
    severity = classify_risk(event_type, intrusion)
    authorized = (
        event_type == "authorized_access"
        and intrusion is False
    )

    item = {
        "eventId": event_id,
        "timestamp": timestamp,
        "device": event.get(
            "device",
            "ESP32_SmartHome_Security"
        ),
        "event": event_type,
        "intrusion": intrusion,
        "authorized": authorized,
        "severity": severity
    }

    # Save event in DynamoDB
    table.put_item(Item=item)

    print("Event saved in DynamoDB:", event_id)
    print("Risk level:", severity)

    # Prepare personalized notification
    subject, description = get_notification(
        event_type,
        severity
    )

    message = (
        "SMART HOME SECURITY SYSTEM\n"
        "--------------------------------\n\n"
        f"{description}\n\n"
        f"Risk level: {severity}\n"
        f"Event: {event_type}\n"
        f"Authorized access: {authorized}\n"
        f"Intrusion: {intrusion}\n"
        f"Device: {item['device']}\n"
        f"Timestamp (UTC): {timestamp}\n"
        f"Event ID: {event_id}\n"
    )

    # Send notification using SNS
    response = sns.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject=subject,
        Message=message
    )

    print("SNS notification sent:", response["MessageId"])

    return {
        "statusCode": 200,
        "body": json.dumps({
            "message": "Event saved and notification sent",
            "eventId": event_id,
            "severity": severity
        })
    }
