<<<<<<< HEAD
# Project Title

## Splunk SOC Monitoring Project

This project demonstrates a SIEM-based security monitoring environment built using Splunk for analyzing multiple network protocol logs including SSH, SMTP, DHCP, DNS, HTTP, and FTP traffic.

## Technologies Used

- Splunk Enterprise
- SPL (Splunk Processing Language)
- Network protocol logs

## Steps to Upload Sample Log Files to Splunk SIEM

### 1. Prepare Sample Log Files
- Ensure the log files contain relevant log events, including timestamps, source IP addresses, usernames, actions (login, logout), etc.
- Save the sample log files in a directory accessible by the Splunk instance.

### 2. Upload Log Files to Splunk
- Log in to the Splunk web interface.
- Navigate to **Settings** > **Add Data**.
- Select **Upload** as the data input method.

### 3. Choose File
- Click on **Select File** and choose the sample log file you prepared earlier.

### 4. Set Source Type
- In the **Set Source Type** section, specify the source type for the uploaded log file.
- Choose the appropriate source type for logs

### 5. Review Settings
- Review other settings such as index, host, and sourcetype.
- Ensure the settings are configured correctly to match the sample log files.

### 6. Click Upload
- Once all settings are configured, click on the **Review** button.
- Review the settings one final time to ensure accuracy.
- Click **Submit** to upload the sample log file to Splunk.

### 7. Verify Upload
- After uploading, navigate to the search bar in the Splunk interface.
- Run a search query to verify that the uploaded events are visible.

