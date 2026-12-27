# VMP HUB

1. Install Python 3.
2. Copy `.env.example` to `.env` and set your three access codes.
3. Run `python3 server.py`, then open http://localhost:8000

Public hosting needs a server that runs Python with a persistent disk, behind HTTPS (set COOKIE_SECURE=1). GitHub Pages cannot run it. Back up `data/`. Never commit `.env`.
