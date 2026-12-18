# ZERO ICT Solutions

## Python version

The active website backend is now Python Flask in `app.py`.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export FLASK_SECRET_KEY="replace-with-a-long-random-secret"
export GOOGLE_CLIENT_ID="your-google-client-id"
export GOOGLE_CLIENT_SECRET="your-google-client-secret"
export GOOGLE_REDIRECT_URI="http://127.0.0.1:8000/auth/google/callback"
export SMTP_HOST="smtp.gmail.com"
export SMTP_PORT="587"
export SMTP_FROM="your-email@gmail.com"
export SMTP_PASSWORD="your-gmail-app-password"
python app.py
```

For Google login, create a Google OAuth Web application and add the exact redirect URI above under Authorized redirect URIs. The Book button now opens Google login automatically when the visitor is not signed in, then returns to the booking form.

Client registration sends a 6-digit email verification code that expires after 10 minutes. For Gmail, use an App Password; never use your normal Gmail password.

Functional service-request system for ZERO ICT Solutions.

## Run locally

```bash
php -S localhost:8000
```

Open `http://localhost:8000`. The SQLite database (`zero_ict.sqlite`) is created automatically after the first API request. Open `http://localhost:8000/portal.php` for client registration/login and the technician dashboard.

## Included

- Service booking saved to SQLite with a unique `ZERO-YYMMDD-XXXXXX` reference.
- Request tracking through the existing Track / Warranty / Receipt dialogs.
- ZERO AI Assistant with a local FAQ fallback.
- Optional OpenAI connection: set `OPENAI_API_KEY` and optionally `OPENAI_MODEL` before starting PHP.
- Passwords are stored with `password_hash`, sessions are HTTP-only/SameSite, and role/ownership checks are enforced server-side.
- Create a technician only from the server terminal: `python create_technician.py tech@example.com 'StrongPasswordHere' 'Technician Name'`.

The current API is in `api.php`; the public UI is in `index.html`. For production, move `zero_ict.sqlite` outside the web root and serve only over HTTPS. Do not create technician accounts through public registration; insert the first technician through a protected deployment script using `password_hash()`.
