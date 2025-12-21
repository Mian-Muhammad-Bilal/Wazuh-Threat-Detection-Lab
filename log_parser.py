import json

LOG_FILE = 'alerts.json'
MIN_SEVERITY = 10

print("AUTOMATION STARTED...")
print(f"Scanning {LOG_FILE} for threats level {MIN_SEVERITY}+...\n")

count = 0

try:
    with open(LOG_FILE, 'r') as i:
        for line in i:
            try:
                alert = json.loads(line)
                rule_level = alert['rule']['level']
                
                if rule_level >= MIN_SEVERITY:
                    count += 1
                    timestamp = alert['timestamp']
                    description = alert['rule']['description']
                    agent = alert['agent']['name']
                    mitre_id = alert['rule'].get('mitre', {}).get('id', 'N/A')
                    
                    print(f"   ALERT!!! #{count}")
                    print(f"   Time:  {timestamp}")
                    print(f"   Agent: {agent}")
                    print(f"   Event: {description}")
                    print(f"   MITRE: {mitre_id}")
                    print("-" * 40)
                    
            except KeyError:
                continue

    print(f"\n Scan Complete. Found {count} critical incidents.")

except FileNotFoundError:
    print(f"Error: Could not find {LOG_FILE}. Did you run the docker cp command?")
