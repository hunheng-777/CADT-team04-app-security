# app/

Member 2 places the Flask application files here (`app.py`, `requirements.txt`, etc.).

Rules enforced by CI/CD:
- All dependencies listed in `app/requirements.txt`
- PEP 8 formatting (`flake8`, max line length 100)
- Parameterized SQL queries only (enforced by Semgrep SAST)
- Never commit `.env` or real secrets
