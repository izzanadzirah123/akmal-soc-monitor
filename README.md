# AKMAL SOC — Infrastructure Switch Monitor

A SOC-themed web dashboard built with Flask and Waitress for monitoring network switch availability, inspecting ports, tracking downtime and security audit logs, and enforcing role-based access control (RBAC) across internal infrastructure.

## Key Features
- **Real-Time Switch & Node Monitoring:** Live reachability checks (`ONLINE` / `DOWN`) and status tracking for monitored switches.
- **Port & Risk Inspection:** Modal-based port inspection to identify open or high-risk ports on target nodes.
- **Role-Based Access Control (RBAC):**
  - **Viewer Mode:** Read-only visibility of switch statuses and basic network topology.
  - **SOC Admin Mode:** Full access to risk port checks, device management (`Edit`), and security audit trails.
- **Security Audit & Downtime Logging:** Automatically records admin actions and availability changes in `audit_logs.json` and `downtime_logs.json`.
- **High-Readability SOC Interface:** Dark-themed dashboard styled with **Inter** and **JetBrains Mono** for clear operational visibility.

## Project Structure
```text
├── app.py                 # Main Flask backend, scanning logic & RBAC routes
├── devices.json           # Monitored switch/node inventory
├── audit_logs.json        # Security & administrative audit trail
├── downtime_logs.json     # Node downtime history logs
├── static/
│   └── logo.jpg           # Dashboard branding asset
└── templates/
    └── index.html         # SOC dashboard frontend UI
