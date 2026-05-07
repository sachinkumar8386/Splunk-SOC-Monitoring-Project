## SSH LOGS


## Steps to Analyze SSH Log Files in Splunk SIEM


### 1. Search for SSH Events
- Open Splunk interface and navigate to the search bar.
- Enter the following search query to retrieve SSH events:
```
index=<your_ssh_index> sourcetype=<your_ssh_sourcetype>
```

### 2. Extract Relevant Fields
- Identify key fields in SSH logs such as timestamps, source IP addresses, usernames, actions, etc.
- Use Splunk's field extraction capabilities or regular expressions to extract these fields for better analysis.
- Example extraction command:
```
| rex field=_raw "<regex_pattern>"

```

### 3. Analyze SSH Activity Patterns
- Determine the distribution of SSH commands executed:
```
index=<your_ssh_index> sourcetype=<your_ssh_sourcetype>
| stats count by command
```
- Identify top users or source IP addresses accessing the SSH server:
```
index=<your_ssh_index> sourcetype=<your_ssh_sourcetype>
| top limit=10 user src_ip
```
- Analyze successful vs. failed SSH login attempts:
```
index=<your_ssh_index> sourcetype=<your_ssh_sourcetype>
| stats count by action
```

### 4. Detect Anomalies
- Look for unusual patterns in SSH activity (e.g., sudden spikes in login attempts):
```
index=<your_ssh_index> sourcetype=<your_ssh_sourcetype>
| timechart span=1h count by _time
```
- Analyze failed login attempts:
```
index=<your_ssh_index> sourcetype=<your_ssh_sourcetype>
| search action="failed"

```
- Investigate SSH sessions from unusual or suspicious source IP addresses:
```
index=<your_ssh_index> sourcetype=<your_ssh_sourcetype>
| search src_ip="suspicious_ip"
```


### 5. Monitor User Behavior
- Identify users with multiple failed login attempts:
```
index=<your_ssh_index> sourcetype=<your_ssh_sourcetype>
| search action="failed"
| stats count by user
```
- Analyze user session durations:
```
index=<your_ssh_index> sourcetype=<your_ssh_sourcetype>
| stats range(_time) as session_duration by session_id
| stats avg(session_duration) as avg_session_duration by user
```

## Conclusion
Analyzing SSH log files using Splunk SIEM provides valuable insights into remote access to servers within a network. By monitoring SSH events, detecting anomalies, and correlating with other logs, organizations can enhance their security posture and protect against unauthorized access and potential security threats.



## DNS LOGS


## Steps to Analyze DNS Log Files in Splunk SIEM

### 1. Search for DNS Events   
- Open Splunk interface and navigate to the search bar.   
- Enter the following search query to retrieve DNS events   
```
index=* sourcetype=dns_sample
```

### 2. Extract Relevant Fields
- Identify key fields in DNS logs such as source IP, destination IP, domain name, query type, response code, etc.   
- As mentioned below,  | regex _raw="(?i)\b(dns|domain|query|response|port 53)\b": This regex searches for common DNS-related keywords in the raw event data.
- Example extraction command:
```
index=* sourcetype=dns_sample | regex _raw="(?i)\b(dns|domain|query|response|port 53)\b"
```

### 3. Identify Anomalies
- Look for unusual patterns or anomalies in DNS activity.
- Example query to identify spikes
```
index=_* OR index=* sourcetype=dns_sample  | stats count by fqdn
```

### 4. Find the top DNS sources
- Use the top command to count the occurrences of each query type:   
```
index=* sourcetype=dns_sample | top fqdn, src_ip
```



### 5. Investigate Suspicious Domains
- Search for domains associated with known malicious activity or suspicious behavior.
- Utilize threat intelligence feeds or reputation databases to identify malicious domains such virustotal.com
- Example search for known malicious domains:
```
index=* sourcetype=dns_sample fqdn="maliciousdomain.com"
```

## Conclusion
Analyzing DNS log files using Splunk SIEM enables security professionals to detect and respond to potential security incidents effectively. By understanding DNS activity and identifying anomalies, organizations can enhance their overall security posture and protect against various cyber threats.



## FTP LOGS


## Steps to Analyze FTP Log Files in Splunk SIEM


### 1. Search for FTP Events   
- Open Splunk interface and navigate to the search bar.
- Enter the following search query to retrieve FTP events
```
index=<your_ftp_index> sourcetype=<your_ftp_sourcetype>
```

### 2.  Extract Relevant Fields
- Identify key fields in FTP logs such as timestamps, source IP, username, commands, filenames, etc.
- Use Splunk's field extraction capabilities or regular expressions to extract these fields for better analysis.
- Example extraction command:
```
| rex field=_raw "^(?<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}).*?(?<source_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).*?(?<username>\w+).*?(?<command>[A-Z]+).*?(?<file_path>\/[\w\/.-]+)
"
```

Explanation:
- `^`: Start of the line.
- `(?<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})`: Matches and captures the timestamp in the format "YYYY-MM-DD HH:MM:SS".
- `.*?`: Matches any character (except for line terminators) as few times as possible.
- `(?<source_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})`: Matches and captures the source IP address.
- `(?<username>\w+)`: Matches and captures the username (assuming it consists of alphanumeric characters).
- `(?<command>[A-Z]+)`: Matches and captures the FTP command (assuming it consists of uppercase letters).
- `(?<file_path>\/[\w\/.-]+)`: Matches and captures the file path (assuming it starts with "/" and can contain alphanumeric characters, "/", ".", and "-").


### 3. Analyze File Transfer Activity
- Determine the frequency and volume of file transfers.
- Identify top users or IP addresses involved in file transfers.
- Analyze the types of files being transferred (e.g., documents, executables, archives).
- Use stats command to calculate statistics such as count, sum, avg, etc.

### 4. Detect Anomalies
- Look for unusual patterns in file transfer activity.
- Analyze sudden spikes or drops in file transfer volume.
- Investigate file transfers to or from suspicious IP addresses.
- Use statistical analysis or machine learning models to detect anomalies.


### 5. Monitor User Behavior
- Monitor user behavior during file transfers.
- Identify users with multiple failed login attempts or unauthorized access attempts.
- Analyze user activity patterns and deviations from normal behavior.

## Conclusion
Analyzing FTP log files using Splunk SIEM provides valuable insights into file transfer activities within a network. By monitoring FTP events, detecting anomalies, and correlating with other logs, organizations can enhance their security posture and protect against various cyber threats.



## HTTP LOGS


## Steps to Analyze HTTP Log Files in Splunk SIEM


### 1. Search for HTTP Events
- Open Splunk interface and navigate to the search bar.
- Enter the following search query to retrieve HTTP events:
```
index=<your_http_index> sourcetype=<your_http_sourcetype>
```

### 2. Extract Relevant Fields
- Identify key fields in HTTP logs such as timestamps, request methods, URLs, response codes, user agents, etc.
- Use Splunk's field extraction capabilities or regular expressions to extract these fields for better analysis.
- Example extraction command:
```
| rex field=_raw "<regex_pattern>"

```

### 3. Analyze Web Traffic Patterns
- Determine the distribution of request methods (GET, POST, etc.) to understand web traffic patterns.
```
index=<your_http_index> sourcetype=<your_http_sourcetype>
| stats count by method
```
- Identify top URLs or endpoints accessed by users.
```
index=<your_http_index> sourcetype=<your_http_sourcetype>
| top limit=10 uri
```
- Analyze response codes to identify errors or successful requests.
```
index=<your_http_index> sourcetype=<your_http_sourcetype>
| stats count by status
```

### 4. Detect Anomalies
- Look for unusual patterns in file transfer activity.
```
index=<your_http_index> sourcetype=<your_http_sourcetype>
| timechart span=1h count by _time
```
- Analyze high volumes of error responses:
```
index=<your_http_index> sourcetype=<your_http_sourcetype>
| stats count by status
| where status >= 400
```
- Investigate file transfers to or from suspicious IP addresses.
```
index=<your_http_index> sourcetype=<your_http_sourcetype>
| search src_ip="suspicious_ip"
```


### 5. Monitor User Behavior
- Identify users with multiple failed login attempts or unauthorized access attempts:
```
index=<your_http_index> sourcetype=<your_http_sourcetype>
| search action="login" status="failed"
| stats count by user
```
- Analyze user session durations and access patterns:
```
index=<your_http_index> sourcetype=<your_http_sourcetype>
| stats range(_time) as session_duration by session_id
| stats avg(session_duration) as avg_session_duration by user
```

## Conclusion
Analyzing FTP log files using Splunk SIEM provides valuable insights into file transfer activities within a network. By monitoring FTP events, detecting anomalies, and correlating with other logs, organizations can enhance their security posture and protect against various cyber threats.



## SMTP LOGS


## Steps to Analyze SMTP Log Files in Splunk SIEM


### 1. Search for SMTP Events
- Open Splunk interface and navigate to the search bar.
- Enter the following search query to retrieve SMTP events
```
index=<your_smtp_index> sourcetype=<your_smtp_sourcetype>
```

### 2. Extract Relevant Fields
- Identify key fields in SMTP logs such as timestamps, sender and recipient addresses, email subjects, etc.
- Use Splunk's field extraction capabilities or regular expressions to extract these fields for better analysis.
- Example extraction command
```
| rex field=_raw "<regex_pattern>"

```

### 3. Analyze Email Traffic Patterns
- Determine the distribution of email senders:
```
index=<your_smtp_index> sourcetype=<your_smtp_sourcetype>
| top limit=10 sender_address
```
- Identify top recipient addresses:
```
index=<your_smtp_index> sourcetype=<your_smtp_sourcetype>
| top limit=10 recipient_address
```

### 4. Detect Anomalies
- Look for unusual patterns in email traffic:
```
index=<your_smtp_index> sourcetype=<your_smtp_sourcetype>
| timechart span=1h count by _time
```

- Investigate emails with unusual attachment types or sizes:
```
index=<your_smtp_index> sourcetype=<your_smtp_sourcetype>
| search attachment_type="unusual_type" OR attachment_size > 1000000
```

### 5. Monitor User Behavior
- Monitor user behavior related to email communication:
```
index=<your_smtp_index> sourcetype=<your_smtp_sourcetype>
| stats count by user
```
- Identify users with multiple failed login attempts or unauthorized access attempts to email accounts:
```
index=<your_smtp_index> sourcetype=<your_smtp_sourcetype>
| search action="login" status="failed"
| stats count by user
```
- Analyze email activity patterns and deviations from normal behavior:
```
index=<your_smtp_index> sourcetype=<your_smtp_sourcetype>
| timechart span=1d count by user
```

## Conclusion
Analyzing SMTP log files with Splunk SIEM enhances network security by monitoring email traffic, detecting anomalies, and correlating data for threat detection. By leveraging Splunk's capabilities, organizations can proactively identify and respond to email-based threats, ensuring the integrity and confidentiality of their communications.



## DHCP LOGS


## Steps to Analyze DHCP Log Files in Splunk SIEM


### 1. 1. Search for DHCP Events
- Open Splunk interface and navigate to the search bar.
- Enter the following search query to retrieve DHCP events:
```
index=<your_dhcp_index> sourcetype=<your_dhcp_sourcetype>
```

### 2. Extract Relevant Fields
- Identify key fields in DHCP logs such as timestamps, IP addresses, lease durations, client identifiers, etc.
- Use Splunk's field extraction capabilities or regular expressions to extract these fields for better analysis.
- Example extraction command
```
| rex field=_raw "<regex_pattern>"

```

### 3. Analyze Email Traffic Patterns
- Determine the distribution of IP address assignments:
```
index=<your_dhcp_index> sourcetype=<your_dhcp_sourcetype>
| stats count by leased_ip
```
- Identify top IP addresses leased by the DHCP server:
```
index=<your_dhcp_index> sourcetype=<your_dhcp_sourcetype>
| top limit=10 leased_ip
```

### 4. Detect Anomalies
- Look for unusual patterns in IP address assignments:
```
index=<your_dhcp_index> sourcetype=<your_dhcp_sourcetype>
| timechart span=1h count by _time
```

- Analyze DHCP requests from unauthorized or unknown clients:
```
index=<your_dhcp_index> sourcetype=<your_dhcp_sourcetype>
| search NOT client_identifier="authorized_identifier"
```

### 5. Monitor IP Address Usage
- Monitor IP address usage over time:
```
index=<your_dhcp_index> sourcetype=<your_dhcp_sourcetype>
| timechart span=1h count by leased_ip
```
- Identify IP addresses with multiple lease renewals or changes:
```
index=<your_dhcp_index> sourcetype=<your_dhcp_sourcetype>
| stats count by leased_ip, lease_renewal
| where count > 1 AND lease_renewal="true"
```
- Analyze DHCP traffic patterns and deviations from normal behavior:
```
index=<your_dhcp_index> sourcetype=<your_dhcp_sourcetype>
| timechart span=1d count by leased_ip
```

## Conclusion
Analyzing DHCP log files using Splunk SIEM provides valuable insights into IP address assignment within a network. By monitoring DHCP events, detecting anomalies, and correlating with other logs, organizations can enhance their network management capabilities, troubleshoot issues, and improve overall network security.