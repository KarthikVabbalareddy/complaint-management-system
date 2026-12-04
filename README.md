# Speak Up: Complaint & Grievance Portal
Stack: HTML/CSS/JavaScript frontend, Node.js + Express backend, SQL (SQLite) database. Requires Node 22.13 or newer (uses Node's built-in SQLite, so nothing needs compiling).

    npm install && npm start      # then open http://localhost:3000

The first run prints the admin email and password in the terminal. Set ADMIN_EMAIL / ADMIN_PASSWORD before the first run to choose your own.

## Features
- Users register, file complaints (with up to 3 photo/PDF attachments), and see status plus the admin's response on their dashboard.
- Admins see every complaint with complainant, location and attachments, set a status, and reply. Admin dashboard has charts: status, category, last 14 days, average response time.
- "Manage admins" lets any admin add or remove other admins. Each reply carries the responding admin's name.
- Profile page for users and admins (click your name at the top right): photo, name, email, mobile, address, about/designation, and password change. Changing your email needs your current password.
- Profile photos: Admin photos appear next to their replies; a user's photo is visible only to that user and admins.
- Password reset by emailed link (valid 30 minutes). Email and optional SMS notifications on new complaints and admin replies. Messages contain only the ticket number and status, never complaint content.

## Notifications setup (optional; without it messages print to the terminal)
    SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, MAIL_FROM     # email
    TWILIO_SID, TWILIO_TOKEN, TWILIO_FROM                      # SMS
    BASE_URL=https://your-domain                               # used in reset links

## Security
Passwords hashed with bcrypt. Complaint titles, descriptions, locations, phone numbers, attachment names and the attachment files themselves are encrypted at rest (AES-256-GCM; key in data/enc.key. Back it up and keep it private). Users can only open their own complaints and files. Every admin route checks the role, and removed admins lose access immediately. Admin actions are logged in an audit table, login is rate-limited, and reset tokens are stored hashed. Deploy behind HTTPS.
