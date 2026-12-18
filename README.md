# Smart Canteen (hackathon demo)
    py -m venv .venv
    .venv\Scripts\activate          (Mac/Linux: source .venv/bin/activate)
    pip install -r requirements.txt
    uvicorn main:app --reload
Open http://127.0.0.1:8000

Demo administrator login: admin@college.edu (password: Demo@1234). Sign in with these credentials using the Log in button; administrator login does not use OTP. To also sign in with a personal mobile number, set `ADMIN_PHONE` on the server to the administrator's number (digits with optional country code; keep it private), then restart the app. Mobile login uses the same administrator password. Student accounts continue to sign in with their college email.
Only the admin account can rename canteens and add, edit, or remove menu items across canteens. Vendor accounts can manage orders but cannot edit menus.
Students: register, use the demo OTP shown in the page, verify, and log in. The OTP expires after 5 minutes. This demo does not send email; replace the demo OTP response with real email delivery before deployment.
Change the email domain with the COLLEGE_DOMAIN environment variable before first run.

Online checkout uses Razorpay. Configure `RAZORPAY_KEY_ID` and `RAZORPAY_KEY_SECRET` as server environment variables before starting the app; never put the secret in browser code or commit it. The app creates Razorpay orders server-side, verifies payment signatures and captured amounts, and only then creates a paid student order. Use Razorpay test credentials to validate the flow before enabling live payments. Paid order cancellations/refunds must be handled by the canteen administrator in the Razorpay dashboard.

Not included: real OTP email, refunds for student-initiated cancellations, AI features, HTTPS. Do not use the demo accounts in real deployment.

Files: main.py (backend), schema.sql (database), static/index.html (front end). Run a single server process.
